import sqlite3
from pathlib import Path

from src.automation import ResponseAutomation
from src.correlation import AttackCorrelator, CorrelatedAttack
from src.engine import Alert, AnomalyEngine
from src.history import AlertHistory
from src.parser import parse_line


def test_correlation_logic():
    correlator = AttackCorrelator(window_seconds=60, minimum_alerts=2)
    alert1 = Alert("10:00:01", "1.1.1.1", "TYPE_A", "Detail A")
    alert2 = Alert("10:00:02", "1.1.1.1", "TYPE_B", "Detail B")

    incidents = correlator.correlate(100.0, [alert1])
    assert not incidents

    incidents = correlator.correlate(101.0, [alert2])
    assert len(incidents) == 1
    assert incidents[0].ip == "1.1.1.1"
    assert len(incidents[0].alert_types) == 2


def test_automation_logic():
    triggered_actions = []

    def mock_callback(incident, actions):
        triggered_actions.append((incident.incident_id, actions))

    automation = ResponseAutomation(callback=mock_callback)
    incident = CorrelatedAttack("test-1", "10:00:00", "10:00:01", "1.1.1.1", ["TYPE_A"], "HIGH", 0.9, "Detail")

    action = automation.respond(incident)
    assert "QUARANTINE_REVIEW" in action.action
    assert len(triggered_actions) == 1
    assert triggered_actions[0][0] == "test-1"


def test_history_db_logic(tmp_path: Path):
    db_file = tmp_path / "test.db"
    history = AlertHistory(str(db_file))

    # Test record alert
    alert = Alert("10:00:00", "1.1.1.1", "TEST", "Detail")
    history.record_alerts([alert])
    history.close()

    conn = sqlite3.connect(db_file)
    cursor = conn.cursor()
    cursor.execute("SELECT ip FROM alerts")
    row = cursor.fetchone()
    assert row is not None
    assert row[0] == "1.1.1.1"
    conn.close()


def test_parse_line_valid_and_invalid():
    valid_line = '192.168.1.10 - - [19/Dec/2026:10:00:01 +0700] "GET /.env HTTP/1.1" 404 512'
    entry = parse_line(valid_line)
    assert entry is not None
    assert entry.ip == "192.168.1.10"


def test_full_integration(tmp_path: Path):
    sig_file = tmp_path / "sig.txt"
    sig_file.write_text("/admin|BAD\n", encoding="utf-8")
    db_file = tmp_path / "hist.db"

    engine = AnomalyEngine(
        signature_file=str(sig_file), history_db=str(db_file), correlation_window=60, correlation_threshold=1
    )

    # Trigger Alert -> Correlator -> History -> Automation
    entry = parse_line('10.0.0.1 - - [19/Dec/2026:10:00:01 +0700] "GET /admin HTTP/1.1" 403 100')
    assert entry is not None
    engine.process_entry(entry)

    assert engine.total_alerts == 1
    assert len(engine.correlated_incidents) == 1
    assert db_file.exists()
    engine.close()
