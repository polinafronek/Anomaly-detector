from __future__ import annotations

import socket
import threading
import time
from collections import deque
from typing import Any

_metrics_lock = threading.RLock()
_LAST_MERGED_ST: dict[str, Any] | None = None

_psutil: Any
try:
    import psutil as _psutil
except ImportError:
    _psutil = None

_io_prev: tuple[float, Any] | None = None
_CUM_T0: float | None = None
_CUM_SENT0: int | None = None
_CUM_RECV0: int | None = None
_SNAPSHOT_RING: deque[tuple[float, dict[str, Any]]] = deque(maxlen=200)
_EMA_TOTAL_KB_S: float = 0.5
_EMA_ALPHA: float = 0.15


def prime_network_counters() -> None:
    _net_io_delta()
    time.sleep(0.12)
    _net_io_delta()


def _net_io_delta() -> tuple[float, float, float, float]:
    global _io_prev, _CUM_T0, _CUM_SENT0, _CUM_RECV0
    if _psutil is None:
        return 0.0, 0.0, 0.0, 0.0
    now = time.time()
    try:
        cur = _psutil.net_io_counters()
    except Exception:
        return 0.0, 0.0, 0.0, 0.0
    if _CUM_T0 is None:
        _CUM_T0 = now
        _CUM_SENT0 = int(cur.bytes_sent)
        _CUM_RECV0 = int(cur.bytes_recv)
    if _io_prev is None:
        _io_prev = (now, cur)
        return 0.0, 0.0, 0.0, 0.0
    t0, prev = _io_prev
    dt = max(now - t0, 0.05)
    _io_prev = (now, cur)
    bs = max(0.0, (cur.bytes_sent - prev.bytes_sent) / dt)
    br = max(0.0, (cur.bytes_recv - prev.bytes_recv) / dt)
    dt_c = max(0.001, now - _CUM_T0)
    bs_c = max(0.0, (cur.bytes_sent - int(_CUM_SENT0)) / dt_c)
    br_c = max(0.0, (cur.bytes_recv - int(_CUM_RECV0)) / dt_c)
    if bs + br < 256.0 and dt_c >= 0.2:
        bs = max(bs, bs_c)
        br = max(br, br_c)
    ps = bs / 800.0
    pr = br / 800.0
    return float(bs), float(br), float(ps), float(pr)


def _iter_connections():
    if _psutil is None:
        return []
    try:
        return _psutil.net_connections(kind="inet")
    except (PermissionError, OSError, AttributeError):
        return []


def _psutil_connection_stats() -> dict[str, Any]:
    tcp = udp = 0
    dports: set[int] = set()
    raddrs: set[str] = set()
    mqttish = 0
    established = 0
    for c in _iter_connections():
        if c.type == socket.SOCK_STREAM:
            tcp += 1
        elif c.type == socket.SOCK_DGRAM:
            udp += 1
        if c.status == "ESTABLISHED":
            established += 1
        ra = getattr(c, "raddr", None)
        if ra and len(ra) >= 2:
            raddrs.add(f"{ra[0]}:{ra[1]}")
            dports.add(int(ra[1]))
            if int(ra[1]) in (1883, 8883, 8884):
                mqttish += 1
    n = max(1, tcp + udp)
    return {
        "tcp": tcp,
        "udp": udp,
        "n": n,
        "dports": dports,
        "raddrs": raddrs,
        "mqttish": mqttish,
        "established": established,
    }


def _merge_packet_into_st(st: dict[str, Any], pdata: dict[str, Any]) -> dict[str, Any]:
    out = dict(st)
    out["pkt_tcp"] = int(pdata["tcp"])
    out["pkt_udp"] = int(pdata["udp"])
    out["mqttish"] = int(st.get("mqttish", 0)) + int(pdata.get("mqttish", 0))
    out["dports"] = set(st["dports"]) | set(pdata["dports"])
    out["raddrs"] = set(st["raddrs"]) | set(pdata["raddrs"])
    return out


def connection_stats() -> dict[str, Any]:
    with _metrics_lock:
        if _LAST_MERGED_ST is not None:
            return dict(_LAST_MERGED_ST)
    return _psutil_connection_stats()


def _proto_percentages(st: dict[str, Any]) -> dict[str, float]:
    tcp = max(int(st["tcp"]), int(st.get("pkt_tcp", 0)))
    udp = max(int(st["udp"]), int(st.get("pkt_udp", 0)))
    mq = int(st["mqttish"])
    n = max(1, tcp + udp)
    pt = 100.0 * tcp / n
    pu = 100.0 * udp / n
    pm = min(40.0, 100.0 * mq / n)
    po = max(2.0, 18.0 + 0.08 * len(st["dports"]))
    s = pt + pu + pm + po
    if s <= 0:
        return {"proto_tcp": 40.0, "proto_udp": 35.0, "proto_mqtt": 15.0, "proto_other": 10.0}
    return {
        "proto_tcp": round(100.0 * pt / s, 1),
        "proto_udp": round(100.0 * pu / s, 1),
        "proto_mqtt": round(100.0 * pm / s, 1),
        "proto_other": round(100.0 * po / s, 1),
    }


def load_tag(load: float) -> str:
    if load < 0.28:
        return "normal"
    if load < 0.48:
        return "elevated"
    if load < 0.72:
        return "suspicious"
    return "surge"


def estimate_anomalous_kbps(load: float, kbytes_up: float, kbytes_down: float) -> float:
    total = kbytes_up + kbytes_down
    if total <= 0:
        return 0.0
    weight = 0.15 + 0.55 * load
    est = weight * load * total
    return round(min(total * 0.95, max(0.0, est)), 3)


def _snapshot_from_rates(
    ts: float,
    bs: float,
    br: float,
    ps: float,
    pr: float,
    st: dict[str, Any],
) -> dict[str, Any]:
    global _EMA_TOTAL_KB_S
    up_kb = bs / 1024.0
    down_kb = br / 1024.0
    total_kb = up_kb + down_kb
    _EMA_TOTAL_KB_S = (1.0 - _EMA_ALPHA) * _EMA_TOTAL_KB_S + _EMA_ALPHA * max(0.001, total_kb)
    baseline = max(0.01, _EMA_TOTAL_KB_S)
    ratio = total_kb / baseline
    if ratio <= 1.0:
        deviation = min(100.0, (1.0 - ratio) * 35.0)
    else:
        deviation = min(100.0, (ratio - 1.0) * 55.0 + 15.0 * min(2.0, ratio - 1.0))
    cpu = 0.0
    if _psutil is not None:
        try:
            cpu = float(_psutil.cpu_percent(interval=None))
        except Exception:
            cpu = 0.0
    deviation = min(100.0, deviation + 0.15 * max(0.0, cpu - 40.0))
    load = min(0.94, max(0.03, deviation / 100.0))
    pkts = max(0.0, ps + pr)
    protos = _proto_percentages(st)
    up_r, down_r = round(up_kb, 3), round(down_kb, 3)
    return {
        "threat": load,
        "deviation_score": round(deviation, 1),
        "kbytes_up": up_r,
        "kbytes_down": down_r,
        "kbytes_anomalous": estimate_anomalous_kbps(load, up_r, down_r),
        "pkts_per_s": round(pkts, 2),
        "scenario": load_tag(load),
        **protos,
    }


def live_metrics() -> dict[str, Any]:
    global _LAST_MERGED_ST
    from api.dashboard import packet_sniffer

    with _metrics_lock:
        now = time.time()
        pdata_dt = packet_sniffer.consume_interval()
        bs, br, ps, pr = _net_io_delta()
        st = _psutil_connection_stats()
        if pdata_dt:
            pdata, dt = pdata_dt
            st = _merge_packet_into_st(st, pdata)
            if int(pdata["bytes_in"]) + int(pdata["bytes_out"]) > 12:
                bs = float(pdata["bytes_out"]) / dt
                br = float(pdata["bytes_in"]) / dt
                ps = float(pdata["pkts_out"]) / dt
                pr = float(pdata["pkts_in"]) / dt
        _LAST_MERGED_ST = st
        d = _snapshot_from_rates(now, bs, br, ps, pr, st)
        _SNAPSHOT_RING.append((now, dict(d)))
        return d


def metrics_at_time(t: float) -> dict[str, Any]:
    if not _SNAPSHOT_RING:
        bs, br, ps, pr = _net_io_delta()
        st = _psutil_connection_stats()
        return _snapshot_from_rates(t, bs, br, ps, pr, st)
    best = min(_SNAPSHOT_RING, key=lambda x: abs(x[0] - t))
    return dict(best[1])


def _primary_ipv4() -> str:
    ip = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.25)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        pass
    if not ip or ip.startswith("127."):
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            ip = "127.0.0.1"
    return ip


def get_topology() -> dict[str, Any]:
    ip = _primary_ipv4()
    parts = ip.split(".")
    subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24" if len(parts) == 4 else "0.0.0.0/0"
    devices = [{"name": "primary", "ip": ip}]
    return {
        "subnet": subnet,
        "description": "Сетевые интерфейсы узла",
        "gateway": {"ip": ip, "role": "Шлюз"},
        "devices": devices,
    }


def flow_rows_from_connections(tick_id: int, count: int | None = None) -> list[dict[str, Any]]:
    n = count if count is not None else 8
    rows: list[dict[str, Any]] = []
    ts = time.strftime("%H:%M:%S", time.localtime())
    for i, c in enumerate(_iter_connections()):
        if len(rows) >= n:
            break
        ra = getattr(c, "raddr", None)
        la = getattr(c, "laddr", None)
        if not ra or len(ra) < 2:
            continue
        lip = la[0] if la and len(la) >= 1 else "—"
        rip, rport = ra[0], int(ra[1])
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        lport = int(la[1]) if la and len(la) >= 2 else 0
        verdict = "OK"
        if rport in (22, 23, 445, 3389, 9100) and proto == "TCP":
            verdict = "ALERT"
        rows.append(
            {
                "id": tick_id * 16 + i,
                "time": ts,
                "src": lip,
                "dst": rip,
                "proto": proto,
                "sport": lport,
                "dport": rport,
                "bytes": 0,
                "verdict": verdict,
                "device": rip,
            }
        )
    return rows


def flow_rows_for_dashboard(tick_id: int, count: int | None = None) -> list[dict[str, Any]]:
    from api.dashboard import packet_sniffer

    if packet_sniffer.is_active():
        rows = packet_sniffer.recent_flow_rows(tick_id, count)
        if rows:
            return rows
    return flow_rows_from_connections(tick_id, count)


def gateway_votes_from_load(load: float, n_votes: int) -> list[str]:
    out: list[str] = []
    for i in range(max(1, n_votes)):
        thr = 0.42 + i * 0.04
        out.append("Anomaly" if load >= thr else "Normal")
    return out
