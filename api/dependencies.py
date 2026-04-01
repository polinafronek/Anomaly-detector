from fastapi import Security, HTTPException
from fastapi.security import APIKeyHeader

from api.config import API_KEY

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def require_api_key(key: str | None = Security(api_key_header)) -> None:
    if not API_KEY:
        return
    if not key or key != API_KEY:
        raise HTTPException(
            status_code=401,
            detail="Требуется заголовок X-API-Key с корректным ключом",
        )
