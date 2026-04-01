from __future__ import annotations

import csv
import io
import os
from typing import Any

import httpx
import plotly.express as px
import streamlit as st

DEFAULT_API = os.environ.get("DETECTOR_API_URL", "http://127.0.0.1:8000")
FEATURE_ORDER = [
    "saddr",
    "sport",
    "daddr",
    "dport",
    "protocol",
    "duration",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "bytes_per_second",
    "pkts_per_second",
    "spkts_per_second",
    "dpkts_per_second",
    "bytes",
    "TnBPSrcIP",
    "pkts",
    "TnP_PerProto",
    "TnP_Per_Dport",
    "TnP_Per_Sport",
    "AR_P_Proto_P_SrcIP",
    "AR_P_Proto_P_DstIP",
    "N_IN_Conn_P_DstIP",
    "N_IN_Conn_P_SrcIP",
    "AR_P_Proto_P_Sport",
    "AR_P_Proto_P_Dport",
    "mean",
    "max",
    "min",
    "std",
]

MODELS = [
    "best_estim_logreg_l1.pkl",
    "best_random_forest.pkl",
    "best_estim_gradient_boosting.pkl",
    "best_estim_knn.pkl",
    "best_mlp.pkl",
    "best_isolation_forest.pkl",
]


def parse_csv(uploaded) -> list[dict[str, float]]:
    text = uploaded.read().decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("Пустой CSV")
    missing = [c for c in FEATURE_ORDER if c not in reader.fieldnames]
    if missing:
        raise ValueError(f"В CSV нет колонок: {missing[:5]}…")
    rows: list[dict[str, float]] = []
    for i, row in enumerate(reader):
        if i >= 200:
            break
        try:
            rows.append({k: float(row[k]) for k in FEATURE_ORDER})
        except (TypeError, ValueError) as e:
            raise ValueError(f"Строка {i + 2}: неверное число — {e}") from e
    if not rows:
        raise ValueError("Нет данных")
    return rows


def call_batch(
    base: str,
    model: str,
    api_key: str,
    rows: list[dict[str, float]],
    explain: bool,
) -> dict[str, Any]:
    headers = {}
    if api_key:
        headers["X-API-Key"] = api_key
    url = f"{base.rstrip('/')}/v1/predict/{model}/batch"
    params = {"explain": "true" if explain else "false"}
    with httpx.Client(timeout=120.0) as client:
        r = client.post(url, json=rows, params=params, headers=headers)
        r.raise_for_status()
        return r.json()


def main():
    st.set_page_config(
        page_title="Детектор аномалий IoT",
        layout="wide",
    )
    st.title("Обнаружение аномалий в сетевом трафике IoT")
    st.caption("Веб-интерфейс к REST API детектора")

    with st.sidebar:
        st.subheader("Подключение")
        api_base = st.text_input("URL API", value=DEFAULT_API)
        api_key = st.text_input("X-API-Key", value=os.environ.get("DETECTOR_API_KEY", ""), type="password")
        explain = st.checkbox("Запрашивать объяснение (XAI)", value=False)
        st.divider()
        model = st.selectbox("Модель", MODELS)

    tab1, tab2 = st.tabs(["Загрузка CSV", "Одна запись (поля)"])

    with tab1:
        up = st.file_uploader("CSV с колонками признаков (как в обучении)", type=["csv"])
        if up and st.button("Классифицировать файл"):
            try:
                rows = parse_csv(up)
            except ValueError as e:
                st.error(str(e))
            else:
                with st.spinner("Запрос к API…"):
                    try:
                        data = call_batch(api_base, model, api_key, rows, explain)
                    except httpx.HTTPStatusError as e:
                        st.error(f"HTTP {e.response.status_code}: {e.response.text[:500]}")
                    except Exception as e:
                        st.error(str(e))
                    else:
                        res = data["results"]
                        st.success(f"Обработано записей: {len(res)}")
                        summary = [
                            {
                                "idx": i,
                                "pred": r["pred"],
                                "ms": r["inference_time_ms"],
                            }
                            for i, r in enumerate(res)
                        ]
                        st.dataframe(summary, use_container_width=True)
                        counts = {}
                        for r in res:
                            counts[r["pred"]] = counts.get(r["pred"], 0) + 1
                        fig = px.bar(
                            x=list(counts.keys()),
                            y=list(counts.values()),
                            labels={"x": "Класс", "y": "Количество"},
                            title="Распределение предсказаний",
                        )
                        st.plotly_chart(fig, use_container_width=True)

    with tab2:
        st.markdown("Заполните признаки одного сетевого потока (числовые поля).")
        vals: dict[str, float] = {}
        cols = st.columns(4)
        for i, name in enumerate(FEATURE_ORDER):
            with cols[i % 4]:
                vals[name] = st.number_input(name, value=0.0, format="%.6f", key=f"f_{name}")
        if st.button("Отправить одну запись"):
            with st.spinner("Запрос…"):
                try:
                    data = call_batch(api_base, model, api_key, [vals], explain)
                except httpx.HTTPStatusError as e:
                    st.error(f"HTTP {e.response.status_code}: {e.response.text[:500]}")
                except Exception as e:
                    st.error(str(e))
                else:
                    r = data["results"][0]
                    st.metric("Решение", r["pred"])
                    st.metric("Время инференса, мс", f"{r['inference_time_ms']:.3f}")
                    if explain and r.get("explanation"):
                        st.subheader("Упрощённое объяснение")
                        st.json(r["explanation"])
                        exp = r["explanation"]
                        if exp and exp[0].get("feature") != "isolation_score":
                            fig2 = px.bar(
                                x=[abs(e["score"]) for e in exp[:8]],
                                y=[e["feature"] for e in exp[:8]],
                                orientation="h",
                                labels={"x": "|вклад|", "y": "Признак"},
                                title="Топ признаков по вкладу (прокси XAI)",
                            )
                            st.plotly_chart(fig2, use_container_width=True)


if __name__ == "__main__":
    main()
