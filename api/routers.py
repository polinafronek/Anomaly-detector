import pickle
import pandas as pd
from pydantic import BaseModel
from fastapi import HTTPException, APIRouter
import os

MODELS_DIR = "../models"
router = APIRouter()

class PredictionInput(BaseModel):
    saddr : float
    sport : float
    daddr : float
    dport : float
    protocol : float
    duration : float
    spkts : float
    dpkts : float
    sbytes : float
    dbytes : float
    bytes_per_second : float
    pkts_per_second : float
    spkts_per_second : float
    dpkts_per_second : float
    bytes : float
    TnBPSrcIP : float
    pkts : float
    TnP_PerProto : float
    TnP_Per_Dport : float
    TnP_Per_Sport : float
    AR_P_Proto_P_SrcIP : float
    AR_P_Proto_P_DstIP : float
    N_IN_Conn_P_DstIP : float
    N_IN_Conn_P_SrcIP : float
    AR_P_Proto_P_Sport : float
    AR_P_Proto_P_Dport : float 
    mean : float
    max : float
    min : float
    std : float

class PredictResponse(BaseModel):
    pred : str

def load_model(model_path: str):
    try:
        with open(model_path, "rb") as f:
            model = pickle.load(f)
        return model
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail="Model file not found")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error loading model: {str(e)}")

@router.get("/health")
def health():
    return {"status": "OK"}

@router.post("/predict/{model_name}", response_model=PredictResponse)
def predict(input_data: PredictionInput, model_name: str):
    df = pd.DataFrame([input_data.dict()])

    if model_name == "best_estim_logreg_l1.pkl":
        df.drop(columns=['N_IN_Conn_P_DstIP', 'TnP_PerProto', 'TnBPSrcIP', 'max', 'pkts', 'spkts', 'spkts_per_second'], inplace=True)

    if model_name == "best_estim_knn.pkl":
        df.drop(columns=['pkts', 'spkts', 'spkts_per_second', 'TnBPSrcIP'], inplace=True)

    model_path = os.path.join(MODELS_DIR, model_name)

    if not os.path.exists(model_path):
        raise HTTPException(status_code=404, detail=f"Model {model_name} not found")

    model = load_model(model_path)

    predictions = model.predict(df)
    result = "Anomaly" if predictions[0] == 0 else "Normal"

    return {"pred": result}





