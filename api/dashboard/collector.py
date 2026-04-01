from __future__ import annotations

import socket
import time
from dataclasses import dataclass
from typing import Any

from api.dashboard.traffic import (
    connection_stats,
    gateway_votes_from_load,
    live_metrics,
    metrics_at_time,
)

_psutil: Any
try:
    import psutil as _psutil
except ImportError:
    _psutil = None


@dataclass
class HostMeta:
    hostname: str
    platform: str
    agent_mode: str
    bytes_sent_per_s: float
    bytes_recv_per_s: float
    open_connections: int
    cpu_percent: float
    scenario: str
    deviation_score: float
    kbytes_anomalous_per_s: float


def _cpu() -> float:
    if _psutil is None:
        return 0.0
    try:
        v = float(_psutil.cpu_percent(interval=None))
        return v if v > 0.0 else 0.0
    except Exception:
        return 0.0


def build_flow_features(
    *,
    sim_metrics: dict[str, Any] | None = None,
) -> tuple[dict[str, float], HostMeta]:
    import platform

    m = sim_metrics if sim_metrics is not None else live_metrics()
    st = connection_stats()
    up_kb = float(m["kbytes_up"])
    down_kb = float(m["kbytes_down"])
    bs = up_kb * 1024.0
    br = down_kb * 1024.0
    base_pkts = max(0.01, float(m["pkts_per_s"]))
    phase = str(m["scenario"])
    load = float(m["threat"])
    deviation_score = float(m["deviation_score"])
    kbytes_anomalous_per_s = float(m["kbytes_anomalous"])

    nconn = max(1, int(st["established"]) or int(st["n"]))
    ndport = max(1, len(st["dports"]))
    nraddr = max(1, len(st["raddrs"]))
    duration = 1.0
    spkts = max(1.0, base_pkts * 0.48)
    dpkts = max(1.0, base_pkts * 0.52)
    sbytes = max(64.0, bs * duration)
    dbytes = max(64.0, br * duration)
    bytes_total = sbytes + dbytes
    base_bps = (sbytes + dbytes) / max(duration, 0.01)

    try:
        local_ip = float(
            int.from_bytes(socket.inet_aton(socket.gethostbyname(socket.gethostname())), "big")
        )
    except Exception:
        h = socket.gethostname() or "local"
        local_ip = float(sum(ord(c) for c in h) % 1000000)

    sport = 32768 + (nconn * 17 + ndport * 3) % 28000
    dport = sorted(st["dports"])[0] if st["dports"] else min(65535, 1024 + (nraddr * 13) % 64000)
    daddr = 167772161 + (nraddr * 104729 + ndport * 97) % 200000000

    tnp_proto = float(max(1, st["tcp"] + st["udp"]))
    tnp_dport = float(ndport)
    tnp_sport = float(max(1, nconn // max(1, ndport)))
    ar_src = min(0.95, 0.02 + 0.12 * load + 0.01 * ndport)
    ar_dst = min(0.95, 0.02 + 0.1 * load + 0.008 * nraddr)
    ar_sport = min(0.95, 0.015 + 0.08 * load)
    ar_dport = min(0.95, 0.02 + 0.15 * (ndport / max(50.0, float(nraddr))))
    n_dst = float(min(500, ndport))
    n_src = float(min(500, nraddr))
    tn_bpsrc = max(0.5, base_bps / max(1.0, float(nraddr)))

    mean = bytes_total / max(spkts + dpkts, 1.0)
    mx = max(sbytes, dbytes)
    mn = min(sbytes, dbytes) * 0.1
    std = max(1.0, abs(mx - mn) * 0.15)

    proto = 6.0 if st["tcp"] >= st["udp"] else 17.0

    features: dict[str, float] = {
        "saddr": local_ip % 1e8,
        "sport": float(sport),
        "daddr": float(daddr),
        "dport": float(dport),
        "protocol": proto,
        "duration": duration,
        "spkts": spkts,
        "dpkts": dpkts,
        "sbytes": sbytes,
        "dbytes": dbytes,
        "bytes_per_second": base_bps,
        "pkts_per_second": base_pkts,
        "spkts_per_second": spkts / max(duration, 0.01),
        "dpkts_per_second": dpkts / max(duration, 0.01),
        "bytes": bytes_total,
        "TnBPSrcIP": tn_bpsrc,
        "pkts": spkts + dpkts,
        "TnP_PerProto": tnp_proto,
        "TnP_Per_Dport": tnp_dport,
        "TnP_Per_Sport": tnp_sport,
        "AR_P_Proto_P_SrcIP": ar_src,
        "AR_P_Proto_P_DstIP": ar_dst,
        "N_IN_Conn_P_DstIP": n_dst,
        "N_IN_Conn_P_SrcIP": n_src,
        "AR_P_Proto_P_Sport": ar_sport,
        "AR_P_Proto_P_Dport": ar_dport,
        "mean": mean,
        "max": mx,
        "min": mn,
        "std": std,
    }

    meta = HostMeta(
        hostname=socket.gethostname(),
        platform=platform.system() + " " + platform.release(),
        agent_mode="Шлюз IoT",
        bytes_sent_per_s=bs,
        bytes_recv_per_s=br,
        open_connections=nconn,
        cpu_percent=_cpu(),
        scenario=phase,
        deviation_score=deviation_score,
        kbytes_anomalous_per_s=kbytes_anomalous_per_s,
    )
    return features, meta


def history_seed_point(t: float, *, n_ui_votes: int = 1) -> dict[str, Any]:
    m = metrics_at_time(t)
    return history_point_from_snapshot(m, t, n_ui_votes=n_ui_votes)


def history_point_from_snapshot(
    m: dict[str, Any],
    t: float,
    *,
    n_ui_votes: int = 1,
) -> dict[str, Any]:
    load = float(m["threat"])
    votes = gateway_votes_from_load(load, max(1, n_ui_votes))
    av = sum(1 for v in votes if v == "Anomaly")
    return {
        "t": t,
        "label": time.strftime("%H:%M:%S", time.localtime(t)),
        "kbytes_up": m["kbytes_up"],
        "kbytes_down": m["kbytes_down"],
        "kbytes_anomalous": m["kbytes_anomalous"],
        "deviation_score": m["deviation_score"],
        "pkts_per_s": m["pkts_per_s"],
        "anomaly_votes": av,
        "scenario": m["scenario"],
    }
