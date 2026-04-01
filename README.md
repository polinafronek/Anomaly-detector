# Детектор аномалий IoT

## Запуск (Docker)

```bash
export DETECTOR_API_KEY='ваш-секрет'
docker compose up --build
```

- API и документация: http://127.0.0.1:8000/docs  
- Дашборд: http://127.0.0.1:8000/dashboard  
- Панель Streamlit: http://127.0.0.1:8501  

В Streamlit укажите тот же `X-API-Key`, что в `DETECTOR_API_KEY`.

## Локально

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export DETECTOR_API_KEY='ваш-секрет'
uvicorn api.main:app --host 0.0.0.0 --port 8000
```

На Raspberry Pi в роли шлюза команды те же. По умолчанию включён **захват пакетов** (libpcap через Scapy): скорости и журнал потоков на дашборде берутся из реального трафика интерфейса. Нужны права `CAP_NET_RAW` (в Docker они уже в `docker-compose`) или запуск от root. Переменные: `DETECTOR_PACKET_CAPTURE=0` — отключить сниффер; `DETECTOR_CAPTURE_IFACE=eth0` — интерфейс (пусто = по умолчанию в Scapy); `DETECTOR_LOCAL_IPS` — доп. IP узла через запятую. Если захват недоступен, используются только метрики `psutil` и сокеты.

Чтобы видеть **весь** трафик шлюза в Docker, обычно нужен `network_mode: host` для сервиса API (иначе в контейнере виден только его виртуальный интерфейс).

В другом терминале:

```bash
export DETECTOR_API_URL=http://127.0.0.1:8000
export DETECTOR_API_KEY='ваш-секрет'
streamlit run ui/app.py
```

## Тесты

```bash
export DETECTOR_API_KEY=test-secret
pytest -q
```


# Ветка Models

Содержит сохранённые обученные модели (.pkl) для детектора аномалий