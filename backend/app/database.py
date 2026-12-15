
import sqlite3
import json
from pathlib import Path
from datetime import date, datetime, timedelta

# Database location
DATABASE_PATH = Path(__file__).resolve().parent.parent / "phishguard.db"


def get_connection():
    """Create and return a database connection."""
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    """Create the analyses table if it does not exist."""
    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT,
                subject TEXT,
                analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                detected_indicators TEXT,
                analysis_details TEXT
            )
        """)
                # Safely add the new column to existing databases
        columns = connection.execute(
            "PRAGMA table_info(analyses)"
        ).fetchall()

        column_names = [column["name"] for column in columns]

        if "analysis_details" not in column_names:
            connection.execute(
                "ALTER TABLE analyses ADD COLUMN analysis_details TEXT"
            )
        connection.commit()
    finally:
        connection.close()


def save_analysis(
    sender,
    subject,
    risk_score,
    risk_level,
    detected_indicators,
    analysis_details
):
    """Save an email analysis and its complete details in the database."""
    connection = get_connection()

    try:
        indicators_json = json.dumps(detected_indicators)
        details_json = json.dumps(analysis_details)

        cursor = connection.execute("""
            INSERT INTO analyses (
                sender,
                subject,
                risk_score,
                risk_level,
                detected_indicators,
                analysis_details
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            sender,
            subject,
            risk_score,
            risk_level,
            indicators_json,
            details_json
        ))

        connection.commit()
        return cursor.lastrowid

    finally:
        connection.close()


def get_sender_history(sender):
    """Retrieve previous analyses for a sender."""
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT *
            FROM analyses
            WHERE LOWER(sender) = LOWER(?)
            ORDER BY analyzed_at DESC
        """, (sender,)).fetchall()

        results = []

        for row in rows:
            analysis = dict(row)
            analysis["detected_indicators"] = json.loads(
                analysis["detected_indicators"] or "[]"
            )
            analysis["analysis_details"] = json.loads(
                analysis["analysis_details"] or "{}"
            )

            results.append(analysis)

        return results

    finally:
        connection.close()


def get_dashboard_stats():
    """Retrieve aggregated statistics for the dashboard."""
    connection = get_connection()

    try:
        row = connection.execute("""
            SELECT
                COUNT(*) AS total_analyses,
                SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END) AS high_risk,
                SUM(CASE WHEN risk_level = 'MEDIUM' THEN 1 ELSE 0 END) AS medium_risk,
                SUM(CASE WHEN risk_level = 'LOW' THEN 1 ELSE 0 END) AS low_risk
            FROM analyses
        """).fetchone()

        return {
            "total_analyses": row["total_analyses"] or 0,
            "high_risk": row["high_risk"] or 0,
            "medium_risk": row["medium_risk"] or 0,
            "low_risk": row["low_risk"] or 0
        }

    finally:
        connection.close()

def get_analysis_history_count(search="", risk="ALL"):
    """Return the number of analysis records matching the filters."""
    connection = get_connection()

    try:
        query = "SELECT COUNT(*) AS total FROM analyses"
        conditions = []
        params = []

        if search:
            conditions.append("""
                (
                    LOWER(COALESCE(sender, '')) LIKE ?
                    OR LOWER(COALESCE(subject, '')) LIKE ?
                )
            """)
            search_term = f"%{search.lower()}%"
            params.extend([search_term, search_term])

        if risk != "ALL":
            conditions.append("risk_level = ?")
            params.append(risk)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        row = connection.execute(query, params).fetchone()
        return row["total"]

    finally:
        connection.close()


def get_analysis_history(limit=10, offset=0, search="", risk="ALL"):
    """Return paginated analysis records matching the filters."""
    connection = get_connection()

    try:
        query = """
            SELECT
                id,
                sender,
                subject,
                analyzed_at,
                risk_score,
                risk_level,
                detected_indicators,
                analysis_details
            FROM analyses
        """

        conditions = []
        params = []

        if search:
            conditions.append("""
                (
                    LOWER(COALESCE(sender, '')) LIKE ?
                    OR LOWER(COALESCE(subject, '')) LIKE ?
                )
            """)
            search_term = f"%{search.lower()}%"
            params.extend([search_term, search_term])

        if risk != "ALL":
            conditions.append("risk_level = ?")
            params.append(risk)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += """
            ORDER BY analyzed_at DESC, id DESC
            LIMIT ? OFFSET ?
        """

        params.extend([limit, offset])

        rows = connection.execute(query, params).fetchall()

        results = []

        for row in rows:
            record = dict(row)

            record["detected_indicators"] = json.loads(
                record["detected_indicators"] or "[]"
            )

            record["analysis_details"] = json.loads(
                record["analysis_details"] or "{}"
            )

            results.append(record)

        return results

    finally:
        connection.close()

def get_threat_intelligence_data():
    """Retrieve aggregated threat intelligence from stored analyses."""
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT
                sender,
                analyzed_at,
                risk_score,
                risk_level,
                analysis_details
            FROM analyses
            ORDER BY analyzed_at DESC
        """).fetchall()

        total_analyses = len(rows)

        overview = {
            "total_analyses": total_analyses,
            "high_risk_analyses": 0,
            "medium_risk_analyses": 0,
            "low_risk_analyses": 0
        }

        senders = {}
        suspicious_urls = {}
        daily_activity = {}

        # Initialize the last 14 calendar days, including days without activity
        today = datetime.now().date()

        for day_offset in range(13, -1, -1):
            activity_date = (today - timedelta(days=day_offset)).isoformat()

            daily_activity[activity_date] = {
                 "date": activity_date,
                "total_analyses": 0,
                "low_risk": 0,
                "medium_risk": 0,
                "high_risk": 0
            }

        for row in rows:
            sender = (row["sender"] or "").strip()
            analyzed_at = row["analyzed_at"] or ""
            risk_level = (row["risk_level"] or "").upper()
            risk_score = row["risk_score"] or 0

            # Risk overview
            if risk_level == "HIGH":
                overview["high_risk_analyses"] += 1
            elif risk_level == "MEDIUM":
                overview["medium_risk_analyses"] += 1
            elif risk_level == "LOW":
                overview["low_risk_analyses"] += 1

            # Daily threat activity
            date = analyzed_at[:10] if analyzed_at else "Unknown"

            if date in daily_activity:
                daily_activity[date]["total_analyses"] += 1

                if risk_level == "HIGH":
                    daily_activity[date]["high_risk"] += 1
                elif risk_level == "MEDIUM":
                    daily_activity[date]["medium_risk"] += 1
                elif risk_level == "LOW":
                    daily_activity[date]["low_risk"] += 1

            # Sender reputation
            if sender:
                sender_key = sender.lower()

                if sender_key not in senders:
                    senders[sender_key] = {
                        "sender": sender,
                        "total_analyses": 0,
                        "high_risk_analyses": 0,
                        "latest_risk_level": risk_level,
                        "latest_risk_score": risk_score,
                        "last_seen": analyzed_at
                    }

                sender_data = senders[sender_key]
                sender_data["total_analyses"] += 1

                if risk_level == "HIGH":
                    sender_data["high_risk_analyses"] += 1

            # Retrieve stored URL analysis
            try:
                details = json.loads(
                    row["analysis_details"] or "{}"
                )
            except (json.JSONDecodeError, TypeError):
                details = {}

            url_analysis = details.get("url_analysis", [])

            if not isinstance(url_analysis, list):
                continue

            for item in url_analysis:
                if not isinstance(item, dict):
                    continue

                if not item.get("suspicious"):
                    continue

                url = item.get("url")

                if not url:
                    continue

                url_key = url.lower()

                if url_key not in suspicious_urls:
                    suspicious_urls[url_key] = {
                        "url": url,
                        "occurrences": 0,
                        "indicators": set(),
                        "last_seen": analyzed_at
                    }

                url_data = suspicious_urls[url_key]
                url_data["occurrences"] += 1

                for indicator in item.get("indicators", []):
                    url_data["indicators"].add(indicator)

        # Prepare sender results
        sender_results = sorted(
            senders.values(),
            key=lambda item: (
                item["high_risk_analyses"],
                item["total_analyses"]
            ),
            reverse=True
        )

        # Prepare suspicious URL results
        url_results = []

        for item in suspicious_urls.values():
            url_results.append({
                "url": item["url"],
                "occurrences": item["occurrences"],
                "indicators": sorted(item["indicators"]),
                "last_seen": item["last_seen"]
            })

        url_results.sort(
            key=lambda item: item["occurrences"],
            reverse=True
        )

        # Prepare chronological activity
        activity_results = sorted(
            daily_activity.values(),
            key=lambda item: item["date"]
        )

        overview["unique_suspicious_urls"] = len(url_results)
        overview["suspicious_url_occurrences"] = sum(
            item["occurrences"] for item in url_results
        )
        overview["senders_with_high_risk_history"] = sum(
            1 for item in sender_results
            if item["high_risk_analyses"] > 0
        )

        return {
            "overview": overview,
            "suspicious_urls": url_results,
            "sender_intelligence": sender_results,
            "threat_activity": activity_results
        }

    finally:
        connection.close()
