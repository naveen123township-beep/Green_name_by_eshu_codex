"""ESHU CODEX — automatic proxy discovery, validation and live pool refill.

Adapted for Craftland Control Center (``proxies.txt`` + ProxyManager):

* Pulls free public HTTP proxy lists from several no-signup public feeds.
* Optionally pulls the proxies from **your own** WebShare account through the
  official API.  Create the free account yourself at https://webshare.io/ ,
  then paste the API key into ``WEBSHARE_API_KEY`` in the environment.
* Checks every candidate with a real HTTP CONNECT tunnel to the Garena login
  host (``100067.connect.garena.com:443``).  Only proxies that answer ``200``
  are added to ``proxies.txt``.
* Runs in a background thread and refills when the number of ready proxies in
  the pool drops below ``CRAFTLAND_AUTO_PROXY_MIN_READY``.
* Tracks auto-added lines in ``.proxy_auto_keys.json`` so manual proxies are
  never rotated/pruned by this engine.

Auto-fetched public proxies are untrusted, shared and often slow: treat them
as disposable capacity, never as a secure route for sensitive credentials.
Your own provider proxies (WebShare API key) are preferred over public lists.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

CONNECT_HOST = "100067.connect.garena.com"
CONNECT_PORT = 443
USER_AGENT = "ESHU-CODEX-AutoProxy/1.0"
MAX_FETCH_BYTES = 2 * 1024 * 1024
_DEFAULT_STATE_FILE = object()


def _base_dir() -> Path:
    return Path(__file__).resolve().parent


def auto_keys_file() -> Path:
    """Path of the auto-added proxy index (env override or local)."""
    raw = (os.environ.get("CRAFTLAND_AUTO_KEYS_FILE")
           or os.environ.get("JNL_AUTO_KEYS_FILE") or "").strip()
    if raw:
        return Path(raw).expanduser()
    return _base_dir() / ".proxy_auto_keys.json"


# List/API fetches must NEVER go through HTTP_PROXY / HTTPS_PROXY from env:
# those may point at the bot proxy pool (dead or out of bandwidth).
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# No-signup public lists (HTTP proxies only). `limit` caps how many fresh
# candidates each source contributes to one validation batch.
PUBLIC_SOURCES = [
    {
        "name": "geonode",
        "url": (
            "https://proxylist.geonode.com/api/proxy-list?limit=100&page=1"
            "&sort_by=lastChecked&sort_type=desc&protocols=http"
        ),
        "kind": "geonode",
        "limit": 100,
    },
    {
        "name": "proxyscrape",
        "url": (
            "https://api.proxyscrape.com/v4/free-proxy-list/get"
            "?request=display_proxies&protocol=http&proxy_format=ipport"
            "&format=text&timeout=5000"
        ),
        "kind": "text",
        "limit": 150,
    },
    {
        "name": "monosans",
        "url": "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
        "kind": "text",
        "limit": 120,
    },
    {
        "name": "thespeedx",
        "url": "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        "kind": "text",
        "limit": 120,
    },
    {
        "name": "proxifly",
        "url": "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
        "kind": "text",
        "limit": 120,
    },
]


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _env_num(names, default, cast, lo, hi):
    if isinstance(names, str):
        names = (names,)
    for name in names:
        raw = os.environ.get(name)
        if raw is None or not str(raw).strip():
            continue
        try:
            value = cast(float(str(raw).strip()))
        except (TypeError, ValueError):
            continue
        return max(lo, min(hi, value))
    return default


# ═══════════════════════════════════════════════════════════════════════
#  Proxy line parsing / formatting
# ═══════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class Candidate:
    host: str
    port: int
    username: str = ""
    password: str = ""

    def line(self) -> str:
        auth = ""
        if self.username:
            auth = (
                urllib.parse.quote(self.username, safe="")
                + ":" + urllib.parse.quote(self.password, safe="") + "@"
            )
        return f"http://{auth}{self.host}:{self.port}"

    def identity(self) -> str:
        return f"{self.host}:{self.port}:{self.username}"


def _valid_host(host: str) -> bool:
    return (bool(host) and len(host) <= 255 and " " not in host
            and "/" not in host and "\t" not in host and "\r" not in host
            and "\n" not in host)


def _parse_proxy_line(raw) -> Candidate | None:
    """Parse common proxy formats into a Candidate (HTTP proxies only)."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s.startswith("#"):
        return None
    try:
        if "://" in s:
            u = urllib.parse.urlsplit(s)
            if u.scheme.lower() not in ("http", "https"):
                return None
            host = (u.hostname or "").strip()
            try:
                port = int(u.port or 0)
            except (TypeError, ValueError):
                return None
            if not _valid_host(host) or not (0 < port < 65536):
                return None
            user = urllib.parse.unquote(u.username or "")
            pw = urllib.parse.unquote(u.password or "")
            return Candidate(host, port, user, pw)

        user = pw = ""
        hostpart = s
        if "@" in s:
            cred, hostpart = s.rsplit("@", 1)
            user, _, pw = cred.partition(":")
        parts = hostpart.split(":")
        if len(parts) == 2:
            host, port_s = parts
        elif len(parts) == 4:
            host, port_s, user, pw = parts
        elif len(parts) > 2 and not user:
            host, port_s = parts[0], parts[1]
            user = parts[2]
            pw = ":".join(parts[3:])
        else:
            return None
        host = host.strip()
        if not _valid_host(host) or not str(port_s).strip().isdigit():
            return None
        port = int(str(port_s).strip())
        if not (0 < port < 65536):
            return None
        return Candidate(host, port, user.strip(), pw.strip())
    except Exception:
        return None


def _parse_text(text: str) -> list[Candidate]:
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("{"):
            continue
        if "," in line:
            continue
        px = _parse_proxy_line(line)
        if px is not None:
            out.append(px)
    return out


def _parse_geonode(payload) -> list[Candidate]:
    out = []
    data = payload.get("data") if isinstance(payload, dict) else payload
    for item in data or []:
        if not isinstance(item, dict):
            continue
        host = str(item.get("ip") or "").strip()
        try:
            port = int(item.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if _valid_host(host) and 0 < port < 65536:
            out.append(Candidate(host, port))
    return out


# ═══════════════════════════════════════════════════════════════════════
#  Source fetching
# ═══════════════════════════════════════════════════════════════════════

def _fetch_url(url: str, headers: dict | None = None, timeout: float = 12.0) -> str:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    req_headers.update(headers or {})
    req = urllib.request.Request(url, headers=req_headers)
    with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_FETCH_BYTES + 1)
    if len(raw) > MAX_FETCH_BYTES:
        raw = raw[:MAX_FETCH_BYTES]
    return raw.decode("utf-8", errors="replace")


def _fetch_webshare(api_key: str, timeout: float = 15.0) -> list[Candidate]:
    """List proxies from the user's own WebShare account (official API v2)."""
    key = (api_key or "").strip()
    if not key:
        return []
    out = []
    url = (
        "https://proxy.webshare.io/api/v2/proxy/list/"
        "?mode=direct&page=1&page_size=100"
    )
    for _ in range(5):
        if not url:
            break
        body = _fetch_url(
            url,
            headers={"Authorization": f"Token {key}", "Accept": "application/json"},
            timeout=timeout,
        )
        data = json.loads(body)
        results = data.get("results") or []
        for item in results:
            if not isinstance(item, dict) or item.get("valid") is False:
                continue
            host = str(item.get("proxy_address") or "").strip()
            try:
                port = int(item.get("port") or 0)
            except (TypeError, ValueError):
                continue
            if not _valid_host(host) or not (0 < port < 65536):
                continue
            out.append(Candidate(
                host, port,
                str(item.get("username") or ""),
                str(item.get("password") or ""),
            ))
        nxt = data.get("next")
        if not nxt or not results or not isinstance(nxt, str):
            break
        if nxt.startswith("/"):
            nxt = "https://proxy.webshare.io" + nxt
        url = nxt
    return out


def _fetch_source(source: dict):
    """Return ``(name, candidates, error_or_None)`` for one source spec."""
    name = str(source.get("name") or "source")
    kind = str(source.get("kind") or "text")
    try:
        if kind == "webshare":
            proxies = _fetch_webshare(
                str(source.get("api_key") or ""),
                timeout=float(source.get("timeout") or 15.0),
            )
        else:
            timeout = float(source.get("timeout") or 12.0)
            text = _fetch_url(str(source["url"]), timeout=timeout)
            if kind == "geonode":
                proxies = _parse_geonode(json.loads(text))
            else:
                proxies = _parse_text(text)
        return name, proxies, None
    except Exception as exc:
        return name, [], f"{type(exc).__name__}: {exc}"


# ═══════════════════════════════════════════════════════════════════════
#  CONNECT validation
# ═══════════════════════════════════════════════════════════════════════

async def _probe_one(px: Candidate, timeout: float, connect_host: str,
                     connect_port: int):
    """Return ``(px, latency_ms)`` when CONNECT returns 200, else None."""
    started = time.perf_counter()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(px.host, px.port), timeout=timeout)
        auth = ""
        if px.username:
            token = base64.b64encode(
                f"{px.username}:{px.password}".encode()).decode()
            auth = f"Proxy-Authorization: Basic {token}\r\n"
        request = (
            f"CONNECT {connect_host}:{connect_port} HTTP/1.1\r\n"
            f"Host: {connect_host}:{connect_port}\r\n"
            f"{auth}"
            "Proxy-Connection: close\r\n"
            f"User-Agent: {USER_AGENT}\r\n\r\n"
        )
        writer.write(request.encode("ascii", errors="ignore"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        parts = line.decode("latin-1", errors="replace").strip().split()
        if (len(parts) >= 2 and parts[0].upper().startswith("HTTP/")
                and parts[1] == "200"):
            latency = round((time.perf_counter() - started) * 1000.0, 1)
            return px, latency
        return None
    except Exception:
        return None
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.4)
            except Exception:
                pass


async def _probe_batch(candidates: list[Candidate], want: int, timeout: float,
                       concurrency: int, connect_host: str,
                       connect_port: int) -> list:
    queue = list(candidates)
    valid = []
    pos = 0

    async def worker():
        nonlocal pos
        while len(valid) < want and pos < len(queue):
            px = queue[pos]
            pos += 1
            result = await _probe_one(px, timeout, connect_host, connect_port)
            if result is not None and len(valid) < want:
                valid.append(result)

    workers = [
        asyncio.create_task(worker())
        for _ in range(max(1, min(int(concurrency), len(queue))))
    ]
    if workers:
        await asyncio.gather(*workers)
    valid.sort(key=lambda item: item[1])
    return valid


def validate_candidates(candidates: list[Candidate], want: int, timeout: float = 6.0,
                        concurrency: int = 120,
                        connect_host: str = CONNECT_HOST,
                        connect_port: int = CONNECT_PORT) -> list:
    """Validate candidates concurrently; stop early once ``want`` pass."""
    if not candidates or want <= 0:
        return []
    return asyncio.run(_probe_batch(
        candidates, int(want), float(timeout), int(concurrency),
        connect_host or CONNECT_HOST, int(connect_port or CONNECT_PORT)))


# ═══════════════════════════════════════════════════════════════════════
#  Background auto-refill manager
# ═══════════════════════════════════════════════════════════════════════

class AutoProxyManager:
    """Background thread that keeps the UI proxy pool stocked."""

    def __init__(self, proxy_manager, log_cb=None, enabled: bool = True,
                 sources: list | None = None, min_ready: int | None = None,
                 target: int | None = None, max_add: int | None = None,
                 interval: float | None = None,
                 retry_interval: float | None = None,
                 timeout: float | None = None, concurrency: int | None = None,
                 max_test: int | None = None, webshare_api_key: str | None = None,
                 connect_host: str | None = None, connect_port: int | None = None,
                 state_file=_DEFAULT_STATE_FILE):
        self.proxy_manager = proxy_manager
        self.log_cb = log_cb
        self.sources = list(sources) if sources is not None else list(PUBLIC_SOURCES)
        self.min_ready = int(
            min_ready if min_ready is not None
            else _env_num(("CRAFTLAND_AUTO_PROXY_MIN_READY", "JNL_AUTO_PROXY_MIN_READY"),
                          6, int, 1, 200))
        self.target = max(self.min_ready, int(
            target if target is not None
            else _env_num(("CRAFTLAND_AUTO_PROXY_TARGET", "JNL_AUTO_PROXY_TARGET"),
                          20, int, 1, 500)))
        self.max_add = int(
            max_add if max_add is not None
            else _env_num(("CRAFTLAND_AUTO_PROXY_MAX_ADD", "JNL_AUTO_PROXY_MAX_ADD"),
                          12, int, 1, 200))
        self.interval = float(
            interval if interval is not None
            else _env_num(("CRAFTLAND_AUTO_PROXY_INTERVAL", "JNL_AUTO_PROXY_INTERVAL"),
                          180.0, float, 20.0, 86400.0))
        self.retry_interval = float(
            retry_interval if retry_interval is not None
            else _env_num(("CRAFTLAND_AUTO_PROXY_RETRY", "JNL_AUTO_PROXY_RETRY"),
                          30.0, float, 10.0, 600.0))
        self.timeout = float(
            timeout if timeout is not None
            else _env_num(("CRAFTLAND_AUTO_PROXY_TIMEOUT", "JNL_AUTO_PROXY_TIMEOUT"),
                          6.0, float, 1.0, 60.0))
        self.concurrency = int(
            concurrency if concurrency is not None
            else _env_num(("CRAFTLAND_AUTO_PROXY_CONCURRENCY", "JNL_AUTO_PROXY_CONCURRENCY"),
                          120, int, 5, 500))
        self.max_test = int(
            max_test if max_test is not None
            else _env_num(("CRAFTLAND_AUTO_PROXY_MAX_TEST", "JNL_AUTO_PROXY_MAX_TEST"),
                          400, int, 10, 2000))
        self.webshare_api_key = (
            webshare_api_key if webshare_api_key is not None
            else os.environ.get("WEBSHARE_API_KEY", "")
        ).strip()
        self.connect_host = connect_host or os.environ.get(
            "CRAFTLAND_PROXY_CONNECT_HOST", CONNECT_HOST) or CONNECT_HOST
        self.connect_port = int(connect_port or os.environ.get(
            "CRAFTLAND_PROXY_CONNECT_PORT", CONNECT_PORT) or CONNECT_PORT)

        self._enabled = threading.Event()
        if enabled:
            self._enabled.set()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._run_soon = bool(enabled)
        self._lock = threading.RLock()
        self._busy = False
        if state_file is _DEFAULT_STATE_FILE:
            self.state_file = auto_keys_file()
        else:
            self.state_file = Path(state_file) if state_file else None
        self._auto_keys: set[str] = self._load_auto_keys()
        self._next_run_at = 0.0
        self._last_nudge = 0.0
        self._initial_logged = False
        self._source_err_seen: set[tuple] = set()
        self._state = {
            "phase": "idle",
            "last_run_at": None,
            "last_result": None,
            "last_added": 0,
            "last_tested": 0,
            "last_valid": 0,
            "last_ready": 0,
            "last_total": 0,
            "last_sources": [],
            "last_error": None,
        }
        self._thread = threading.Thread(
            target=self._run_loop, name="eshu-auto-proxy", daemon=True)

    # ── helpers ─────────────────────────────────────────────────
    @property
    def enabled(self) -> bool:
        return self._enabled.is_set()

    def _log(self, level: str, message: str) -> None:
        prefix = {
            "ok": "[+] ", "warn": "[!] ", "error": "[-] ", "info": "[i] ",
        }.get(level, "[i] ")
        line = prefix + str(message)
        if self.log_cb:
            try:
                self.log_cb(line)
                return
            except Exception:
                pass
        print(line)

    def _load_auto_keys(self) -> set:
        if not self.state_file:
            return set()
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except Exception:
            return set()
        keys = data.get("keys", []) if isinstance(data, dict) else data
        if not isinstance(keys, list):
            return set()
        return {str(k) for k in keys if isinstance(k, str) and k}

    def _save_auto_keys(self) -> None:
        if not self.state_file:
            return
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_file.with_name(self.state_file.name + ".tmp")
            tmp.write_text(
                json.dumps({"keys": sorted(self._auto_keys)}, indent=0),
                encoding="utf-8")
            os.replace(tmp, self.state_file)
        except Exception as exc:
            self._log("warn", f"Auto proxy: could not save auto-proxy index: {exc}")

    def _rows(self) -> list:
        try:
            payload = self.proxy_manager.status_payload()
        except Exception:
            return []
        out = []
        for r in (payload.get("proxies") or []) if isinstance(payload, dict) else []:
            key = str(r.get("proxy") or "").strip()
            if not key:
                continue
            try:
                cooling = int(r.get("cooldown_s") or 0)
            except (TypeError, ValueError):
                cooling = 0
            out.append({
                "key": key,
                "status": str(r.get("status") or "unknown"),
                "cooling_s": max(0, cooling),
            })
        return out

    @staticmethod
    def _is_ready(row: dict) -> bool:
        return row.get("status") != "dead" and int(row.get("cooling_s") or 0) <= 0

    def _ready_count(self, rows: list) -> int:
        return sum(1 for r in rows if self._is_ready(r))

    def _remove_auto(self, keys) -> int:
        keys = list(dict.fromkeys(str(k) for k in (keys or []) if k))
        if not keys:
            return 0
        try:
            removed = int(self.proxy_manager.remove(keys) or 0)
        except Exception as exc:
            self._log("warn", f"Auto proxy: could not remove old auto-proxy(ies): {exc}")
            return 0
        if removed:
            for k in keys:
                self._auto_keys.discard(k)
            self._save_auto_keys()
        return removed

    def _add_auto_lines(self, lines: list[str]) -> set[str]:
        if not lines:
            return set()
        before = {r["key"] for r in self._rows()}
        try:
            self.proxy_manager.add(list(lines))
        except Exception as exc:
            self._log("warn", f"Auto proxy: could not add validated proxies: {exc}")
            return set()
        after = {r["key"] for r in self._rows()}
        added = after - before
        if added:
            self._auto_keys.update(added)
            self._save_auto_keys()
        return added

    def _set_phase(self, phase: str) -> None:
        with self._lock:
            self._state["phase"] = phase

    def _active_sources(self) -> list:
        sources = [dict(s) for s in self.sources]
        if self.webshare_api_key:
            sources.insert(0, {
                "name": "webshare",
                "kind": "webshare",
                "api_key": self.webshare_api_key,
                "limit": 100,
                "timeout": 15.0,
            })
        return sources

    def _gather_candidates(self, rows: list, sources: list):
        existing = set()
        for row in rows:
            key = str(row.get("key") or "")
            if not key:
                continue
            px = _parse_proxy_line(key)
            existing.add(px.identity() if px is not None else key)

        fetched = []
        if sources:
            with ThreadPoolExecutor(max_workers=max(1, min(8, len(sources)))) as ex:
                futures = [ex.submit(_fetch_source, src) for src in sources]
                for src, fut in zip(sources, futures):
                    try:
                        name, proxies, err = fut.result()
                    except Exception as exc:
                        name, proxies, err = (
                            str(src.get("name") or "source"), [],
                            f"{type(exc).__name__}: {exc}")
                    fetched.append((src, name, proxies, err))

        per_source = []
        queued = set(existing)
        stats = []
        for src, name, proxies, err in fetched:
            limit = int(src.get("limit") or 120)
            fresh = []
            for px in proxies:
                ident = px.identity()
                if not ident or ident in queued:
                    continue
                queued.add(ident)
                fresh.append(px)
                if len(fresh) >= limit:
                    break
            per_source.append(fresh)
            stats.append({
                "name": name,
                "fetched": len(proxies),
                "fresh": len(fresh),
                "error": err,
            })

        candidates = []
        while len(candidates) < self.max_test and any(per_source):
            for bucket in per_source:
                if bucket and len(candidates) < self.max_test:
                    candidates.append(bucket.pop(0))
        return candidates, stats

    def _log_source_errors(self, stats: list) -> None:
        current = set()
        for st in stats:
            err = st.get("error")
            if not err:
                continue
            signature = (st.get("name"), err)
            current.add(signature)
            if signature not in self._source_err_seen:
                self._log("warn",
                          f"Auto proxy source '{st.get('name')}' failed: {err}")
        self._source_err_seen = current

    # ── lifecycle / control ─────────────────────────────────────
    def start(self) -> None:
        if not self._thread.is_alive():
            self._thread = threading.Thread(
                target=self._run_loop, name="eshu-auto-proxy", daemon=True)
            self._thread.start()

    def set_enabled(self, enabled: bool) -> None:
        enabled = bool(enabled)
        if enabled:
            self._enabled.set()
            with self._lock:
                self._run_soon = True
            self._wake.set()
        else:
            self._enabled.clear()
            self._wake.set()

    def trigger(self) -> bool:
        """Request a fetch cycle as soon as possible (ignored while OFF)."""
        if not self._enabled.is_set():
            return False
        with self._lock:
            self._run_soon = True
        self._wake.set()
        return True

    def notify_pool_change(self) -> None:
        """Called after proxy health/failure changes; wake when pool is low."""
        if not self._enabled.is_set() or self._stop.is_set():
            return
        now = time.monotonic()
        with self._lock:
            if self._busy or now - self._last_nudge < 5.0:
                return
            self._last_nudge = now
        rows = self._rows()
        if self._ready_count(rows) >= self.min_ready:
            return
        with self._lock:
            if (self._busy or self._stop.is_set()
                    or not self._enabled.is_set()):
                return
            self._run_soon = True
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=3.0)

    def _next_wait(self) -> float:
        rows = self._rows()
        if self._ready_count(rows) < self.min_ready:
            return min(self.interval, self.retry_interval)
        return self.interval

    def _wait_next(self) -> bool:
        with self._lock:
            if self._run_soon:
                self._run_soon = False
                self._next_run_at = time.monotonic()
                return True
        deadline = time.monotonic() + self._next_wait()
        with self._lock:
            self._next_run_at = deadline
        while not self._stop.is_set() and self.enabled:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return True
            woke = self._wake.wait(min(remaining, 1.0))
            if self._stop.is_set() or not self.enabled:
                return False
            if woke:
                self._wake.clear()
                with self._lock:
                    run_soon = self._run_soon
                    self._run_soon = False
                if run_soon:
                    self._next_run_at = time.monotonic()
                    return True
        return False

    def _run_loop(self) -> None:
        while not self._stop.is_set():
            if not self._enabled.is_set():
                self._wake.wait(1.0)
                self._wake.clear()
                continue
            if not self._wait_next():
                continue
            if self._stop.is_set() or not self._enabled.is_set():
                continue
            try:
                self.run_cycle()
            except Exception as exc:
                with self._lock:
                    self._state["last_result"] = "error"
                    self._state["last_error"] = f"{type(exc).__name__}: {exc}"
                self._log("error",
                          f"Auto proxy cycle failed: {type(exc).__name__}: {exc}")

    # ── status ──────────────────────────────────────────────────
    def status(self) -> dict:
        now = time.monotonic()
        with self._lock:
            state = dict(self._state)
            state["last_sources"] = [
                dict(s) for s in self._state.get("last_sources", [])
            ]
            busy = self._busy
            enabled = self.enabled
            if busy:
                next_in = 0
            elif not enabled:
                next_in = 0
            else:
                next_in = max(0, int(round(self._next_run_at - now)))
            state.update({
                "enabled": enabled,
                "busy": busy,
                "phase": state.get("phase", "idle") if busy else (
                    "disabled" if not enabled else "idle"),
                "alive": self._thread.is_alive(),
                "next_run_in": next_in,
                "auto_tracked": len(self._auto_keys),
                "webshare_configured": bool(self.webshare_api_key),
                "config": {
                    "min_ready": self.min_ready,
                    "target": self.target,
                    "max_add": self.max_add,
                    "interval": self.interval,
                    "retry_interval": self.retry_interval,
                    "timeout": self.timeout,
                    "concurrency": self.concurrency,
                    "max_test": self.max_test,
                    "sources": len(self.sources) + (1 if self.webshare_api_key else 0),
                    "provider": "webshare+public" if self.webshare_api_key else "public",
                },
            })
            return state

    # ── one refill cycle ────────────────────────────────────────
    def run_cycle(self, manual: bool = False) -> None:
        with self._lock:
            if self._busy:
                return
            self._busy = True
            self._state.update({
                "phase": "checking",
                "last_run_at": _now(),
                "last_error": None,
                "last_tested": 0,
                "last_valid": 0,
                "last_added": 0,
            })
        try:
            self._cycle_body(manual)
        finally:
            with self._lock:
                self._busy = False
                self._state["phase"] = "idle" if self.enabled else "disabled"

    def _cycle_body(self, manual: bool) -> None:
        rows = self._rows()
        auto_keys = self._auto_keys

        # 0. Forget tracked keys that are no longer in the live pool.
        live = {r["key"] for r in rows}
        stale = auto_keys - live
        if stale:
            auto_keys.difference_update(stale)
            self._save_auto_keys()

        # 1. Drop auto-added proxies that are cooling down after failures.
        cooling = [r["key"] for r in rows
                   if r["key"] in auto_keys and r["cooling_s"] > 0]
        if cooling:
            removed = self._remove_auto(cooling)
            if removed:
                self._log("info",
                          f"Auto proxy: pruned {removed} cooling auto-proxy(ies)")
        rows = self._rows()
        total = len(rows)
        ready = self._ready_count(rows)
        with self._lock:
            self._state["last_ready"] = ready
            self._state["last_total"] = total

        # 2. Healthy pool: nothing to do.
        if ready >= self.min_ready:
            with self._lock:
                self._state.update({
                    "last_result": "skipped",
                    "last_added": 0,
                    "last_tested": 0,
                    "last_valid": 0,
                })
            if manual or not self._initial_logged:
                self._initial_logged = True
                self._log(
                    "info",
                    f"Auto proxy: pool healthy ({ready} ready / {total} total, "
                    f"min {self.min_ready}) — no fetch needed")
            return

        # 3. Make room when the pool is at the soft capacity.
        max_pool = self.target + self.max_add
        if total >= max_pool:
            to_remove = []
            projected = total
            for row in rows:
                if projected <= self.target:
                    break
                if row["key"] in auto_keys:
                    to_remove.append(row["key"])
                    projected -= 1
            rotated = self._remove_auto(to_remove)
            if rotated:
                self._log("info",
                          f"Auto proxy: rotated out {rotated} old auto-proxy(ies)")
                rows = self._rows()
                total = len(rows)
                ready = self._ready_count(rows)
                with self._lock:
                    self._state["last_ready"] = ready
                    self._state["last_total"] = total

        space = max(0, max_pool - total)
        want = min(self.max_add, max(1, self.target - ready), space)
        if want <= 0:
            message = (
                f"Auto proxy: {ready} ready of {total} proxies but the pool is at "
                f"capacity ({max_pool}) with manually added proxies — remove some "
                f"to free room for auto refill")
            with self._lock:
                self._state.update({"last_result": "capacity",
                                    "last_error": message})
            self._log("warn", message)
            return

        self._log(
            "info",
            f"Auto proxy: only {ready} ready of {total} proxies "
            f"(min {self.min_ready}) — fetching {want} replacement(s)…")

        # 4. Fetch candidate lists.
        self._set_phase("fetching")
        sources = self._active_sources()
        candidates, stats = self._gather_candidates(rows, sources)
        self._log_source_errors(stats)
        with self._lock:
            self._state["last_sources"] = stats
        if not candidates:
            message = "Auto proxy: no fresh candidates from any source"
            with self._lock:
                self._state.update({"last_result": "no_candidates",
                                    "last_error": message})
            self._log("warn", message)
            return

        # 5. Validate via HTTP CONNECT to the Garena login host.
        self._set_phase("validating")
        with self._lock:
            self._state["last_tested"] = len(candidates)
        self._log(
            "info",
            f"Auto proxy: testing {len(candidates)} candidate(s) via CONNECT "
            f"{self.connect_host}:{self.connect_port} …")
        valid = validate_candidates(
            candidates, want=want, timeout=self.timeout,
            concurrency=self.concurrency, connect_host=self.connect_host,
            connect_port=self.connect_port)

        # 6. Add validated proxies live + persist.
        self._set_phase("adding")
        lines = [px.line() for px, _latency in valid[:want]]
        added_keys = set()
        if lines and not self._stop.is_set() and self.enabled:
            added_keys = self._add_auto_lines(lines)
        rows = self._rows()
        total = len(rows)
        ready = self._ready_count(rows)
        added = len(added_keys)
        with self._lock:
            self._state.update({
                "last_added": added,
                "last_valid": len(valid),
                "last_ready": ready,
                "last_total": total,
                "last_result": "added" if added else "no_valid",
            })
        if added:
            self._initial_logged = True
            avg_ms = (sum(lat for _, lat in valid) / max(1, len(valid))
                      if valid else 0.0)
            self._log(
                "ok",
                f"Auto proxy: tested {len(candidates)} candidate(s), "
                f"{len(valid)} passed CONNECT, +{added} added "
                f"(~{avg_ms:.0f} ms) · pool now {ready} ready / {total}")
        else:
            message = (
                f"Auto proxy: tested {len(candidates)} candidate(s) — none "
                f"passed the CONNECT check; keeping current pool")
            with self._lock:
                self._state["last_error"] = message
            self._log("warn", message)


# ═══════════════════════════════════════════════════════════════════════
#  Process singleton (created/started by ui_server.main)
# ═══════════════════════════════════════════════════════════════════════

_manager = None
_manager_lock = threading.Lock()


def get_manager(proxy_manager, log_cb=None, enabled: bool | None = None,
                start: bool = False):
    global _manager
    with _manager_lock:
        if _manager is None:
            _manager = AutoProxyManager(
                proxy_manager,
                log_cb=log_cb,
                enabled=True if enabled is None else bool(enabled),
            )
        elif log_cb is not None and _manager.log_cb is None:
            _manager.log_cb = log_cb
        if start and not _manager._thread.is_alive():
            _manager.start()
        return _manager
