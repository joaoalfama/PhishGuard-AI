
import os
import tempfile
import logging

logger = logging.getLogger(__name__)

from fastapi import FastAPI, File, HTTPException, UploadFile, Query
from fastapi.middleware.cors import CORSMiddleware

from backend.app.phishing_analyzer import analyze_phishing_email
from backend.app.risk_analyzer import calculate_risk
from backend.app.database import (
    initialize_database,
    save_analysis,
    get_sender_history,
    get_dashboard_stats,
    get_analysis_history,
    get_analysis_history_count,
    get_threat_intelligence_data
)

MAX_EMAIL_SIZE = 5 * 1024 * 1024  # 5 MB
app = FastAPI(
    title="PhishGuard-AI API",
    description="API for detecting potential phishing emails.",
    version="1.1.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "http://127.0.0.1:5501",
        "http://localhost:5501"
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup_event():
    """Initialize the database when the API starts."""
    initialize_database()


@app.get("/")
def home():
    return {
        "message": "PhishGuard-AI API is running!",
        "status": "online"
    }


@app.post("/analyze-email")
async def analyze_email_endpoint(file: UploadFile = File(...)):

    if not file.filename or not file.filename.lower().endswith(".eml"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a valid .eml file."
        )

    content = await file.read(MAX_EMAIL_SIZE + 1)

    if len(content) > MAX_EMAIL_SIZE:
        raise HTTPException(
            status_code=413,
             detail="The uploaded email exceeds the maximum allowed size of 5 MB."
    )

    if not content:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is empty."
        )

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            suffix=".eml",
            delete=False
        ) as temp_file:
            temp_file.write(content)
            temp_path = temp_file.name

 
        result = analyze_phishing_email(temp_path)

        email_data = result["email"]
        sender = email_data.get("sender")
        subject = email_data.get("subject")

        # Retrieve previous sender analyses before saving the current one
        previous_analyses = (
            get_sender_history(sender)
            if sender else []
        )

        # Recalculate risk using the sender's history
        risk_data = calculate_risk(
            result["url_analysis"],
            result["content_analysis"],
            sender_history=previous_analyses
        )

        # Update the analysis result
        result["risk_assessment"] = risk_data

        # Save the updated analysis
        analysis_id = save_analysis(
            sender,
            subject,
            risk_data["risk_score"],
            risk_data["risk_level"],
            risk_data["detected_indicators"],
            result
        )

        result["database"] = {
            "analysis_id": analysis_id,
            "saved": True,
            "previous_analyses": len(previous_analyses),
            "previously_analyzed": len(previous_analyses) > 0
        }

        return result

    except HTTPException:
        raise

    except Exception:
        logger.exception("Email analysis failed")

        raise HTTPException(
            status_code=500,
            detail="Email analysis failed. Please try again later."
        )

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


@app.get("/analysis-history")
def analysis_history_endpoint(
    limit: int = Query(default=10, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    search: str = Query(default=""),
    risk: str = Query(default="ALL", pattern="^(ALL|HIGH|MEDIUM|LOW)$")
):
    """Return filtered and paginated email analyses."""

    return {
        "analyses": get_analysis_history(
            limit=limit,
            offset=offset,
            search=search,
            risk=risk
        ),
        "limit": limit,
        "offset": offset,
        "total": get_analysis_history_count(
            search=search,
            risk=risk
        )
    }
@app.get("/threat-intelligence")
def threat_intelligence_endpoint():
    """Return aggregated threat intelligence data."""
    return get_threat_intelligence_data()

@app.get("/stats")
def dashboard_stats_endpoint():
    """Return aggregated statistics for the dashboard."""
    return get_dashboard_stats()




@app.get("/sender-history")
def sender_history_endpoint(
    sender: str = Query(..., min_length=1)
):
    """Retrieve previous analyses associated with a sender."""

    history = get_sender_history(sender)

    return {
        "sender": sender,
        "total_analyses": len(history),
        "analyses": history
    }
