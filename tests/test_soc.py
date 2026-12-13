from pathlib import Path

from soc_analyst.detections import detect_all, iocs
from soc_analyst.parsers import parse_file, parse_ssh, parse_web
from soc_analyst.triage import build_prompt, write_report

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def alerts():
    events = parse_file(SAMPLES / "auth.log") + parse_file(SAMPLES / "access.log")
    return detect_all(events)


def test_parsers():
    ev = parse_ssh("Dec 11 03:14:10 web01 sshd[1]: Failed password for invalid user test from 203.0.113.45 port 1 ssh2")
    assert ev.action == "failed" and ev.user == "test" and ev.ip == "203.0.113.45"
    web = parse_web('192.0.2.1 - - [11/Dec/2026:10:00:01 +0000] "GET /a?q=%27x HTTP/1.1" 200 1 "-" "UA"')
    assert web.path == "/a?q='x" and web.status == 200


def test_detects_brute_force_and_compromise():
    rules = {(a.rule, a.ip) for a in alerts()}
    assert ("SSH brute force", "203.0.113.45") in rules
    assert ("Successful login after brute force", "203.0.113.45") in rules
    assert not any(a.ip == "192.0.2.11" for a in alerts())  # one typo is not an attack


def test_detects_web_attacks_with_mitre_mapping():
    by_rule = {a.rule: a for a in alerts()}
    for rule in ["SQL injection attempt", "Path traversal attempt", "Sensitive file probing",
                 "Cross-site scripting attempt", "Command injection attempt", "Known scanner user-agent"]:
        assert rule in by_rule, rule
    assert by_rule["SQL injection attempt"].severity == "critical"  # got HTTP 200
    assert by_rule["SQL injection attempt"].mitre.startswith("T1190")


def test_no_false_positives_on_normal_traffic():
    assert not any(a.ip == "192.0.2.10" for a in alerts())


def test_iocs_and_ordering():
    a = alerts()
    assert a[0].severity == "critical"
    assert iocs(a)["203.0.113.45"]["techniques"] == ["T1078", "T1110"]


def test_report_and_prompt_injection_is_contained():
    a = alerts()
    report = write_report(a)
    assert "compromise is likely" in report and "Disable the compromised account" in report
    prompt = build_prompt(a)
    assert prompt.startswith("<alerts>") and "</alerts>" in prompt
