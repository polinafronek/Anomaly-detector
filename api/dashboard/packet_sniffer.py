from __future__ import annotations

import logging
import os
import socket
import threading
import time
from typing import Any

log = logging.getLogger(__name__)

_lock = threading.RLock()
_stop = threading.Event()
_thread: threading.Thread | None = None
_active = False
_broken_reason: str | None = None
_iface: str | None = None

_local_ips: set[str] = set()
_acc_start = 0.0
_bytes_in = 0
_bytes_out = 0
_pkts_in = 0
_pkts_out = 0
_tcp_seen = 0
_udp_seen = 0
_mqtt_hits = 0
_pkt_dports: set[int] = set()
_pkt_raddrs: set[str] = set()
_flows: dict[tuple[Any, ...], dict[str, Any]] = {}
_MAX_FLOWS = 5000
_PRUNE_EVERY = 400


def _is_rfc1918_lan(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    if a == 10:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    return False


def _is_local_host(ip: str) -> bool:
    return ip in _local_ips or ip.startswith("127.")


def _is_lan(ip: str) -> bool:
    return _is_rfc1918_lan(ip) or _is_local_host(ip)


def refresh_local_ips() -> None:
    global _local_ips
    ips: set[str] = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.25)
        try:
            s.connect(("8.8.8.8", 80))
            ips.add(s.getsockname()[0])
        finally:
            s.close()
    except Exception:
        pass
    try:
        import psutil as ps

        for lst in ps.net_if_addrs().values():
            for ad in lst:
                if ad.family == socket.AF_INET and ad.address:
                    ips.add(ad.address)
    except Exception:
        pass
    for e in os.environ.get("DETECTOR_LOCAL_IPS", "").split(","):
        e = e.strip()
        if e:
            ips.add(e)
    _local_ips = {x for x in ips if x and not x.startswith("127.")}


def _flow_key_add(
    src: str,
    sport: int,
    dst: str,
    dport: int,
    pname: str,
    plen: int,
) -> None:
    key = (src, int(sport), dst, int(dport), pname)
    now = time.time()
    e = _flows.get(key)
    if not e:
        if len(_flows) >= _MAX_FLOWS:
            drop = [k for k, v in _flows.items() if now - float(v["last"]) > 45.0]
            for k in drop[: _PRUNE_EVERY]:
                _flows.pop(k, None)
            if len(_flows) >= _MAX_FLOWS:
                _flows.pop(next(iter(_flows)))
        e = {"pkts": 0, "bytes": 0, "last": 0.0}
        _flows[key] = e
    e["pkts"] = int(e["pkts"]) + 1
    e["bytes"] = int(e["bytes"]) + plen
    e["last"] = now


def _handle_packet(pkt: Any) -> None:
    global _bytes_in, _bytes_out, _pkts_in, _pkts_out
    global _tcp_seen, _udp_seen, _mqtt_hits
    try:
        from scapy.layers.inet import IP, TCP, UDP
    except ImportError:
        return
    if IP not in pkt:
        return
    ip = pkt[IP]
    try:
        plen = max(int(ip.len), 20)
    except Exception:
        plen = len(bytes(pkt))
    src, dst = ip.src, ip.dst
    proto = int(ip.proto)
    sport = dport = 0
    pname = "IP"
    tcp_inc = udp_inc = 0
    if TCP in pkt:
        sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
        pname = "TCP"
        tcp_inc = 1
    elif UDP in pkt:
        sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
        pname = "UDP"
        udp_inc = 1
    else:
        if proto == 6:
            tcp_inc = 1
        elif proto == 17:
            udp_inc = 1

    sl, dl = _is_lan(src), _is_lan(dst)
    if sl and not dl:
        bi, bo, pi, po = 0, plen, 0, 1
    elif dl and not sl:
        bi, bo, pi, po = plen, 0, 1, 0
    elif sl and dl:
        h = plen // 2
        bi, bo, pi, po = h, plen - h, 1, 1
    else:
        h = plen // 2
        bi, bo, pi, po = h, plen - h, 1, 1

    with _lock:
        _bytes_in += bi
        _bytes_out += bo
        _pkts_in += pi
        _pkts_out += po
        _tcp_seen += tcp_inc
        _udp_seen += udp_inc
        if dport in (1883, 8883, 8884) or sport in (1883, 8883, 8884):
            _mqtt_hits += 1
        if dport:
            _pkt_dports.add(dport)
        if dst:
            _pkt_raddrs.add(f"{dst}:{dport}" if dport else dst)
        _flow_key_add(src, sport, dst, dport, pname, plen)


def _sniff_loop() -> None:
    global _active, _broken_reason, _acc_start
    refresh_local_ips()
    _acc_start = time.time()
    iface = _iface or os.environ.get("DETECTOR_CAPTURE_IFACE", "").strip() or None
    try:
        from scapy.all import sniff

        _active = True
        _broken_reason = None
        while not _stop.is_set():
            sniff(
                iface=iface,
                prn=_handle_packet,
                store=False,
                timeout=2,
            )
    except Exception as e:
        _broken_reason = str(e)
        log.warning("packet capture stopped: %s", e)
    finally:
        _active = False


def start_background_capture() -> None:
    global _thread, _iface, _acc_start
    raw = os.environ.get("DETECTOR_PACKET_CAPTURE", "1").strip().lower()
    if raw in ("0", "false", "no", "off"):
        return
    if _thread is not None and _thread.is_alive():
        return
    _iface = os.environ.get("DETECTOR_CAPTURE_IFACE", "").strip() or None
    _acc_start = time.time()
    _stop.clear()
    _thread = threading.Thread(target=_sniff_loop, name="packet-sniffer", daemon=True)
    _thread.start()


def stop_capture() -> None:
    _stop.set()
    if _thread is not None:
        _thread.join(timeout=2.0)


def is_active() -> bool:
    return _active


def status() -> dict[str, Any]:
    return {
        "enabled": os.environ.get("DETECTOR_PACKET_CAPTURE", "1").strip().lower()
        not in ("0", "false", "no", "off"),
        "capturing": _active,
        "thread_alive": _thread is not None and _thread.is_alive(),
        "iface": _iface or os.environ.get("DETECTOR_CAPTURE_IFACE") or "default",
        "error": _broken_reason,
    }


def consume_interval() -> tuple[dict[str, Any], float] | None:
    global _acc_start, _bytes_in, _bytes_out, _pkts_in, _pkts_out
    global _tcp_seen, _udp_seen, _mqtt_hits
    if not _active:
        return None
    with _lock:
        now = time.time()
        dt = max(0.05, min(120.0, now - _acc_start))
        snap = {
            "bytes_in": _bytes_in,
            "bytes_out": _bytes_out,
            "pkts_in": _pkts_in,
            "pkts_out": _pkts_out,
            "tcp": _tcp_seen,
            "udp": _udp_seen,
            "mqttish": _mqtt_hits,
            "dports": set(_pkt_dports),
            "raddrs": set(_pkt_raddrs),
        }
        _bytes_in = _bytes_out = _pkts_in = _pkts_out = 0
        _tcp_seen = _udp_seen = _mqtt_hits = 0
        _pkt_dports.clear()
        _pkt_raddrs.clear()
        _acc_start = now
        return snap, dt


def recent_flow_rows(tick_id: int, count: int | None = None, max_age: float = 45.0) -> list[dict[str, Any]]:
    n = count if count is not None else 12
    now = time.time()
    with _lock:
        items: list[tuple[float, tuple[Any, ...], dict[str, Any]]] = []
        for k, v in _flows.items():
            if now - float(v["last"]) > max_age:
                continue
            items.append((float(v["last"]), k, v))
    items.sort(key=lambda x: x[0], reverse=True)
    ts = time.strftime("%H:%M:%S", time.localtime())
    rows: list[dict[str, Any]] = []
    for i, (_, key, v) in enumerate(items[:n]):
        src, sport, dst, dport, pname = key
        dport_i = int(dport)
        verdict = "OK"
        if pname == "TCP" and dport_i in (22, 23, 445, 3389, 9100):
            verdict = "ALERT"
        rows.append(
            {
                "id": tick_id * 32 + i,
                "time": ts,
                "src": str(src),
                "dst": str(dst),
                "proto": str(pname),
                "sport": int(sport),
                "dport": dport_i,
                "bytes": int(v["bytes"]),
                "verdict": verdict,
                "device": str(dst),
            }
        )
    return rows
