from flask import Flask, render_template, jsonify, Response
from pathlib import Path
from datetime import datetime, timezone
import json
import csv
import io

app = Flask(__name__)

# Project directories
BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent
CONFIG_FILE = PROJECT_DIR / "config" / "config.json"
LOG_FILE = PROJECT_DIR / "logs" / "events.jsonl"

VALID_SEVERITIES = {"Information", "Warning", "Critical"}


def load_events():
    """Read security events from the JSON Lines log."""

    if not LOG_FILE.is_file():
        return []

    events = []

    try:
        with LOG_FILE.open("r", encoding="utf-8-sig") as file:
            for line in file:
                if not line.strip():
                    continue

                try:
                    event = json.loads(line)

                    if not isinstance(event, dict):
                        continue

                    severity = str(
                        event.get("severity", "Information")
                    ).capitalize()

                    if severity not in VALID_SEVERITIES:
                        severity = "Information"

                    events.append({
                        "timestamp": str(
                            event.get("timestamp", "")
                        ),
                        "event_type": str(
                            event.get("event_type", "UNKNOWN")
                        ),
                        "file_path": str(
                            event.get("file_path", "")
                        ),
                        "severity": severity,
                        "message": str(
                            event.get("message", "")
                        )
                    })

                except (json.JSONDecodeError, ValueError):
                    continue

    except OSError as error:
        app.logger.error("Unable to read event log: %s", error)

    events.sort(
        key=lambda event: event["timestamp"],
        reverse=True
    )

    return events


def calculate_statistics(events):
    """Calculate security statistics."""

    return {
        "total_events": len(events),
        "critical_events": sum(
            event["severity"] == "Critical"
            for event in events
        ),
        "warning_events": sum(
            event["severity"] == "Warning"
            for event in events
        ),
        "information_events": sum(
            event["severity"] == "Information"
            for event in events
        ),
        "modified_files": sum(
            event["event_type"].upper() in
            {"MODIFIED_FILE", "FILE_MODIFIED", "HASH_CHANGED"}
            for event in events
        ),
        "new_files": sum(
            event["event_type"].upper() in {"NEW_FILE", "FILE_CREATED"}
            for event in events
        ),
        "deleted_files": sum(
            event["event_type"].upper() in
            {"DELETED_FILE", "FILE_DELETED"}
            for event in events
        )
    }


@app.route("/")
def dashboard():
    """Display the main dashboard."""
    return render_template("index.html")


@app.route("/api/events")
def get_events():
    """Return all recorded security events."""
    return jsonify(load_events())


@app.route("/api/statistics")
def get_statistics():
    """Return calculated dashboard statistics."""
    events = load_events()
    return jsonify(calculate_statistics(events))


@app.route("/api/dashboard")
def get_dashboard_data():
    """Return all dashboard information in one response."""

    events = load_events()

    return jsonify({
        "statistics": calculate_statistics(events),
        "events": events,
        "last_updated": datetime.now(
            timezone.utc
        ).isoformat(),
        "log_available": LOG_FILE.is_file()
    })


@app.route("/api/health")
def health_check():
    """Check whether the dashboard API is running."""

    return jsonify({
        "status": "online",
        "log_available": LOG_FILE.is_file()
    })

@app.route("/api/export/csv")
def export_csv():
    """Export recorded file integrity events as a CSV report."""

    events = load_events()
    output = io.StringIO()
    writer = csv.writer(output)

    # CSV column headers
    writer.writerow(["Timestamp", "Event Type", "File Path", "Severity", "Message"])

    # Prevent spreadsheet formula injection
    def safe_csv_value(value):
        text = str(value or "")

        if text.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + text

        return text

    # Write security events
    for event in events:
        writer.writerow([
            safe_csv_value(event["timestamp"]),
            safe_csv_value(event["event_type"]),
            safe_csv_value(event["file_path"]),
            safe_csv_value(event["severity"]),
            safe_csv_value(event["message"])
        ])

    filename = (
        "FIM_Security_Report_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".csv"
    )

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{filename}"'
            ),
            "Cache-Control": "no-store"
        }
    )


def load_dashboard_configuration():
    try:
        with CONFIG_FILE.open("r", encoding="utf-8-sig") as file:
            config = json.load(file)
        dashboard = config.get("Dashboard", {})
        return (
            str(dashboard.get("Host", "127.0.0.1")),
            int(dashboard.get("Port", 5000)),
        )
    except (OSError, json.JSONDecodeError, ValueError):
        return "127.0.0.1", 5000


if __name__ == "__main__":
    host, port = load_dashboard_configuration()
    app.run(
        host=host,
        port=port,
        debug=False
    )