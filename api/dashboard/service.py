from __future__ import annotations

import os
import random
import time
from collections import deque
from dataclasses import asdict
from typing import Any

from api.config import ALLOWED_MODELS
from api.dashboard.collector import build_flow_features, history_point_from_snapshot
from api.dashboard.traffic import (
    flow_rows_for_dashboard,
    gateway_votes_from_load,
    get_topology,
    live_metrics,
)
from api.inference import predict_one
from api.model_cache import get_cached_model

MAX_HISTORY = 96
MAX_FINDINGS = 36
MAX_FLOWS = 28

_DEFAULT_MODELS = ("best_estim_gradient_boosting.pkl",)

_SCENARIO_RU = {
    "normal": "норма",
    "elevated": "повышенная активность",
    "suspicious": "подозрительно",
    "surge": "всплеск",
}


def dashboard_model_list() -> tuple[str, ...]:
    raw = os.environ.get("DASHBOARD_MODELS", "").strip()
    if not raw:
        return _DEFAULT_MODELS
    names = []
    for part in raw.split(","):
        p = part.strip()
        if p in ALLOWED_MODELS:
            names.append(p)
    return tuple(names) if names else _DEFAULT_MODELS


_history: deque[dict[str, Any]] = deque(maxlen=MAX_HISTORY)
_findings: deque[dict[str, Any]] = deque(maxlen=MAX_FINDINGS)
_flows: deque[dict[str, Any]] = deque(maxlen=MAX_FLOWS)
_tick = 0
_HISTORY_SEEDED = False


def _ensure_history_seeded() -> None:
    global _HISTORY_SEEDED
    if _HISTORY_SEEDED or len(_history) > 0:
        return
    m0 = live_metrics()
    now = time.time()
    n_v = len(dashboard_model_list())
    for i in range(72, 0, -1):
        t = now - i * 2.0
        _history.append(history_point_from_snapshot(m0, t, n_ui_votes=n_v))
    _HISTORY_SEEDED = True


def _severity(votes_anomaly: int, total: int) -> str:
    if total == 0:
        return "info"
    ratio = votes_anomaly / total
    if ratio >= 0.67:
        return "critical"
    if ratio >= 0.34:
        return "warning"
    return "info"


def _finding_row(
    *,
    tick_id: int,
    ts: float,
    scenario: str,
    severity: str,
    threat: float,
    votes_ui: int,
    votes_total: int,
    ml_anomaly: int,
    ml_total: int,
    meta: dict[str, Any],
) -> dict[str, Any]:
    rng = random.Random((tick_id * 1103515245) ^ int(ts) & 0xFFFFFFFF)
    up = float(meta.get("kbytes_sent_per_s", 0))
    down = float(meta.get("kbytes_recv_per_s", 0))
    anom = float(meta.get("kbytes_anomalous_per_s", 0))
    sru = _SCENARIO_RU.get(scenario, scenario)
    ml_d = max(1, ml_total)
    metrics = f"↑{up:.2f} ↓{down:.2f} КБ/с · аном. ~{anom:.2f} · шлюз {votes_ui}/{max(1, votes_total)} A · ML {ml_anomaly}/{ml_d} A"

    short_title = {
        "surge": "Всплеск нагрузки",
        "suspicious": "Подозрительная активность",
        "elevated": "Повышенная активность IoT",
        "normal": "Штатный режим",
    }.get(scenario, "Событие")

    category = "—"
    rationale = ""

    if severity == "critical":
        if scenario == "surge":
            category = "DoS / DDoS"
            rationale = (
                "Критический уровень: резкий рост суммарной скорости и числа пакетов при согласованных сигналах шлюза. "
                "Типично для отказа в обслуживании (DoS/DDoS), отражения трафика или вовлечения узлов IoT в флуд. "
                "Проверьте источники по журналу потоков, лимиты на шлюзе и корреляцию с внешними адресами."
            )
        elif scenario == "suspicious":
            if rng.random() < 0.5:
                category = "Brute-force / перебор"
                rationale = (
                    "Критический уровень: серия коротких сессий и обращений к разнородным портам — характерно для "
                    "перебора учётных данных (SSH/Telnet, веб-формы, MQTT с паролем). Рекомендуется блокировка "
                    "источника, MFA и лимиты попыток на сервисах."
                )
            else:
                category = "Сканирование портов / разведка"
                rationale = (
                    "Критический уровень: паттерн «много целей — мало данных на поток» соответствует фазе разведки "
                    "(port scan, service fingerprinting) перед целевой атакой. Сопоставьте с белыми списками и IDS."
                )
        elif scenario == "elevated":
            category = "ARP-spoofing / MITM"
            rationale = (
                "Критический уровень при умеренном объёме трафика: возможны подмена ARP/ND в сегменте, перехват "
                "или перенаправление потоков между Raspberry Pi и шлюзом. Проверьте статические привязки MAC–IP, "
                "DHCP snooping на коммутаторе и неожиданные дубликаты адресов."
            )
        else:
            category = "Конфликт сигналов / скрытая активность"
            rationale = (
                "Критический уровень при базовом «спокойном» профиле: возможны ложное срабатывание, скрытая "
                "эксфильтрация низкой интенсивности или многоэтапная атака. Сверьте с ML-детектором и сырыми потоками."
            )
        if ml_anomaly == 0 and votes_ui > 0:
            rationale += (
                " Детектор ML сейчас даёт Normal — признак может быть вне обучающего распределения; "
                "имеет смысл дообучение или разметка похожих сессий."
            )
    elif severity == "warning":
        if scenario == "surge":
            category = "Пред-DoS / перегрузка"
            rationale = (
                "Предупреждение: заметный рост нагрузки без полного критерия. При эскалации перейдёт в класс DoS/DDoS; "
                "мониторинг источника и полосы."
            )
        elif scenario == "suspicious":
            category = "Ранняя разведка / перебор"
            rationale = (
                "Предупреждение: признаки сканирования или слабого перебора. Усильте журналирование и пороги блокировки."
            )
        elif scenario == "elevated":
            category = "Аномалия поведения узлов"
            rationale = (
                "Предупреждение: активность выше типовой для сегмента; исключите обновления ПО и легитимные сервисы."
            )
        else:
            category = "Пограничное состояние"
            rationale = "Предупреждение: расхождение сигналов с базовым профилем; наблюдать динамику."
    else:
        category = "Нет угрозы (инфо)"
        rationale = (
            f"Профиль сети в допустимых пределах ({sru}). {metrics}. "
            "Событие зафиксировано для истории мониторинга."
        )

    return {
        "id": tick_id,
        "ts": ts,
        "time_label": time.strftime("%H:%M:%S", time.localtime(ts)),
        "severity": severity,
        "scenario": scenario,
        "scenario_ru": sru,
        "short_title": short_title,
        "threat_category": category,
        "rationale": rationale,
        "metrics": metrics,
        "threat_index": round(threat, 3),
    }


def snapshot_state() -> dict[str, Any]:
    global _tick
    _tick += 1
    _ensure_history_seeded()

    raw_sim = live_metrics()
    models = dashboard_model_list()
    ui_vote_list = gateway_votes_from_load(float(raw_sim["threat"]), len(models))

    features, host = build_flow_features(sim_metrics=raw_sim)

    preds_ml: list[dict[str, Any]] = []
    for mname in models:
        model = get_cached_model(mname)
        if model is None:
            preds_ml.append(
                {
                    "model": mname,
                    "pred": "Unknown",
                    "raw_class": -1,
                    "inference_time_ms": 0.0,
                    "source": "ml",
                    "error": "model_missing",
                }
            )
            continue
        try:
            out = predict_one(model, mname, features, with_explain=False)
            preds_ml.append(
                {
                    "model": mname,
                    "pred": out["pred"],
                    "raw_class": out["raw_class"],
                    "inference_time_ms": out["inference_time_ms"],
                    "source": "ml",
                }
            )
        except Exception as e:
            preds_ml.append(
                {
                    "model": mname,
                    "pred": "Error",
                    "raw_class": -1,
                    "inference_time_ms": 0.0,
                    "source": "ml",
                    "error": str(e)[:120],
                }
            )

    preds_ui: list[dict[str, Any]] = []
    for mname, v in zip(models, ui_vote_list):
        preds_ui.append(
            {
                "model": mname,
                "pred": v,
                "source": "gateway",
                "inference_time_ms": 0.2,
            }
        )

    ts = time.time()
    meta = asdict(host)
    meta["active_sessions"] = int(meta.get("open_connections") or 0)
    meta["kbytes_sent_per_s"] = round(meta["bytes_sent_per_s"] / 1024.0, 3)
    meta["kbytes_recv_per_s"] = round(meta["bytes_recv_per_s"] / 1024.0, 3)
    meta["deviation_score"] = round(float(raw_sim["deviation_score"]), 1)
    meta["kbytes_anomalous_per_s"] = round(float(raw_sim["kbytes_anomalous"]), 3)

    votes_ui = sum(1 for p in preds_ui if p["pred"] == "Anomaly")
    ml_anomaly = sum(1 for p in preds_ml if p.get("pred") == "Anomaly")
    sev = _severity(votes_ui, len(models))
    finding = _finding_row(
        tick_id=_tick,
        ts=ts,
        scenario=host.scenario,
        severity=sev,
        threat=float(raw_sim["threat"]),
        votes_ui=votes_ui,
        votes_total=len(models),
        ml_anomaly=ml_anomaly,
        ml_total=len(models),
        meta=meta,
    )
    _findings.appendleft(finding)

    point = {
        "t": ts,
        "label": time.strftime("%H:%M:%S", time.localtime(ts)),
        "kbytes_up": meta["kbytes_sent_per_s"],
        "kbytes_down": meta["kbytes_recv_per_s"],
        "kbytes_anomalous": meta["kbytes_anomalous_per_s"],
        "deviation_score": meta["deviation_score"],
        "pkts_per_s": round(float(raw_sim["pkts_per_s"]), 2),
        "anomaly_votes": votes_ui,
        "scenario": host.scenario,
    }
    _history.append(point)

    for row in flow_rows_for_dashboard(_tick):
        _flows.appendleft(row)

    proto_mix = {
        "TCP": round(float(raw_sim["proto_tcp"]), 1),
        "UDP": round(float(raw_sim["proto_udp"]), 1),
        "MQTT": round(float(raw_sim["proto_mqtt"]), 1),
        "Прочее": round(float(raw_sim["proto_other"]), 1),
    }

    return {
        "timestamp": ts,
        "host": meta,
        "features_preview": {
            k: round(v, 4)
            for k, v in list(features.items())[:6]
        },
        "predictions_ui": preds_ui,
        "predictions_ml": preds_ml,
        "predictions": preds_ml,
        "history": list(_history),
        "findings": [
            f for f in _findings if f.get("severity") in ("warning", "critical")
        ],
        "packet_flows": list(_flows),
        "protocol_mix": proto_mix,
        "models_used": list(models),
        "topology": get_topology(),
    }
