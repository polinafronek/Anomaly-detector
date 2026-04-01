from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from api.config import ALLOWED_MODELS, MODELS_DIR
from api.dependencies import require_api_key
from api.inference import load_model, predict_one

router = APIRouter(prefix="/v1", tags=["detector"])


class PredictionInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    saddr: float
    sport: float
    daddr: float
    dport: float
    protocol: float
    duration: float = Field(..., ge=0)
    spkts: float = Field(..., ge=0)
    dpkts: float = Field(..., ge=0)
    sbytes: float = Field(..., ge=0)
    dbytes: float = Field(..., ge=0)
    bytes_per_second: float
    pkts_per_second: float
    spkts_per_second: float
    dpkts_per_second: float
    bytes: float = Field(..., ge=0)
    TnBPSrcIP: float
    pkts: float = Field(..., ge=0)
    TnP_PerProto: float
    TnP_Per_Dport: float
    TnP_Per_Sport: float
    AR_P_Proto_P_SrcIP: float
    AR_P_Proto_P_DstIP: float
    N_IN_Conn_P_DstIP: float
    N_IN_Conn_P_SrcIP: float
    AR_P_Proto_P_Sport: float
    AR_P_Proto_P_Dport: float
    mean: float
    max: float
    min: float
    std: float = Field(..., ge=0)


class PredictResponse(BaseModel):
    pred: str
    raw_class: int
    inference_time_ms: float
    explanation: list[dict] | None = None


class BatchPredictResponse(BaseModel):
    results: list[PredictResponse]
    model: str


@router.get("/health")
def health():
    from api.dashboard.packet_sniffer import status as packet_capture_status

    return {
        "status": "OK",
        "service": "detector-api",
        "packet_capture": packet_capture_status(),
    }


@router.get("/models", dependencies=[Depends(require_api_key)])
def list_models():
    found = []
    missing = []
    for name in sorted(ALLOWED_MODELS):
        path = MODELS_DIR / name
        if path.is_file():
            found.append(name)
        else:
            missing.append(name)
    return {"available": found, "missing": missing, "models_dir": str(MODELS_DIR)}


@router.post(
    "/predict/{model_name}",
    response_model=PredictResponse,
    dependencies=[Depends(require_api_key)],
)
def predict_single(
    input_data: PredictionInput,
    model_name: str,
    explain: Annotated[bool, Query()] = False,
):
    if model_name not in ALLOWED_MODELS:
        raise HTTPException(status_code=400, detail="Неизвестная модель")
    model_path = MODELS_DIR / model_name
    if not model_path.is_file():
        raise HTTPException(
            status_code=404,
            detail=f"Файл модели не найден: {model_path}",
        )
    try:
        model = load_model(model_path)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка загрузки модели: {e}") from e

    payload = predict_one(
        model,
        model_name,
        input_data.model_dump(),
        with_explain=explain,
    )
    if not explain:
        payload.pop("explanation", None)
    return payload


@router.post(
    "/predict/{model_name}/batch",
    response_model=BatchPredictResponse,
    dependencies=[Depends(require_api_key)],
)
def predict_batch(
    rows: list[PredictionInput],
    model_name: str,
    explain: Annotated[bool, Query()] = False,
):
    if len(rows) > 500:
        raise HTTPException(status_code=400, detail="Не более 500 строк за запрос")
    if model_name not in ALLOWED_MODELS:
        raise HTTPException(status_code=400, detail="Неизвестная модель")
    model_path = MODELS_DIR / model_name
    if not model_path.is_file():
        raise HTTPException(status_code=404, detail=f"Модель не найдена: {model_name}")
    try:
        model = load_model(model_path)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка загрузки модели: {e}") from e

    results = []
    for row in rows:
        payload = predict_one(
            model,
            model_name,
            row.model_dump(),
            with_explain=explain,
        )
        if not explain:
            payload.pop("explanation", None)
        results.append(PredictResponse(**payload))
    return BatchPredictResponse(results=results, model=model_name)
