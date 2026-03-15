from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict
from datetime import datetime

from backend.services.model_service import predict
from backend.services.virustotal_service import scan as vt_scan
from backend.services.google_sb_service import check as gsb_check
from backend.utils.fusion import combine
from backend.utils.url_utils import normalize_url
from backend.routes.history import save_scan

router = APIRouter()

class ScanRequest(BaseModel):
    url: str
    js_trace: Optional[str] = ""

class ScanResponse(BaseModel):
    url: str
    verdict: str
    confidence: float
    threat_score: int
    ai_result: Dict
    vt_result: Dict
    gsb_result: Dict
    fusion_explanation: str
    timestamp: str

@router.post("/scan", response_model=ScanResponse)
async def scan_url(request: ScanRequest):
    try:
        # Validate and normalize URL
        normalized_url = normalize_url(request.url)
        
        # Run AI model
        ai_result = predict(normalized_url, request.js_trace or "")
        
        # Run VirusTotal
        vt_result = await vt_scan(normalized_url)

        # Run Google Safe Browsing
        gsb_result = await gsb_check(normalized_url)
        
        # Fuse results
        fused = combine(ai_result, vt_result, gsb_result)
        
        # Create response
        response = ScanResponse(
            url=normalized_url,
            verdict=fused["verdict"],
            confidence=fused["confidence"],
            threat_score=fused["threat_score"],
            ai_result=ai_result,
            vt_result=vt_result,
            gsb_result=gsb_result,
            fusion_explanation=fused["explanation"],
            timestamp=datetime.utcnow().isoformat()
        )
        
        # Save to history
        save_scan({**response.dict(), "scan_type": "url"})
        
        return response
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

