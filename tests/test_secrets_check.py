"""How the leaked-secrets check behaves in each mode, with a stand-in for gitleaks.

Exit codes from the real gitleaks (run with --exit-code 2): 0 nothing found, 2 found,
anything else means it broke. A check on block that couldn't run must stop the release:
'couldn't check' never looks like 'passed'."""
import json
import os
import subprocess

import pytest

FINDING = [{"RuleID": "aws-access-token", "File": "config.ini", "StartLine": 3,
            "Commit": "abcdef1234567890", "Secret": "REDACTED"}]


def scan_script(workflow):
    steps = workflow["jobs"]["leaked-secrets"]["steps"]
    return next(s for s in steps if s.get("id") == "scan")


def run(workflow, tmp_path, mode, gitleaks_exit=0, findings=None, installed="success", changes=""):
    step = scan_script(workflow)
    fake = tmp_path / "bin" / "gitleaks"
    fake.parent.mkdir(exist_ok=True)
    report = json.dumps(findings or [])
    # Writes the report wherever --report-path says, then exits like gitleaks would.
    fake.write_text(f"""#!/bin/sh
printf '%s\\n' "$@" > args
while [ $# -gt 0 ]; do [ "$1" = --report-path ] && printf '%s' '{report}' > "$2"; shift; done
exit {gitleaks_exit}
""")
    fake.chmod(0o755)
    out, summary = tmp_path / "out", tmp_path / "summary"
    env = {**os.environ, "PATH": f"{fake.parent}:{os.environ['PATH']}", "MODE": mode,
           "INSTALLED": installed, "CHANGES": changes, "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary)}
    p = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, env=env,
                       capture_output=True, text=True)
    results = json.loads((tmp_path / "security-results" / "leaked-secrets.json").read_text())
    return p, results, out.read_text(), summary.read_text()


def test_scan_step_gets_mode_and_install_outcome(workflow):
    env = scan_script(workflow)["env"]
    assert env["MODE"] == "${{ inputs.leaked-secrets }}"
    assert env["INSTALLED"] == "${{ steps.install.outcome }}"


def test_default_is_block(workflow):
    inp = workflow["on"]["workflow_call"]["inputs"]["leaked-secrets"]
    assert inp["default"] == "block" and inp["type"] == "string"


def test_nothing_found_passes(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "block")
    assert p.returncode == 0
    assert r == {"check": "leaked-secrets", "mode": "block", "status": "passed", "blocked": False, "findings": []}
    assert "status=passed" in out
    assert "passed" in summary


def test_found_on_block_stops_and_says_why(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "block", gitleaks_exit=2, findings=FINDING)
    assert p.returncode != 0
    assert r["status"] == "found" and r["blocked"] is True
    assert r["findings"] == [{"rule": "aws-access-token", "file": "config.ini", "line": 3, "commit": "abcdef1"}]
    assert "::error" in p.stdout and "config.ini" in p.stdout and "aws-access-token" in p.stdout
    assert "REDACTED" not in json.dumps(r), "the secret itself is never copied into the results"
    assert "blocked" in summary.lower()


def test_found_on_warn_goes_through_with_a_warning(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "warn", gitleaks_exit=2, findings=FINDING)
    assert p.returncode == 0
    assert r["status"] == "found" and r["blocked"] is False
    assert "::warning" in p.stdout and "config.ini" in p.stdout


def test_off_does_not_scan(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "off", gitleaks_exit=2, findings=FINDING)
    assert p.returncode == 0
    assert r["status"] == "off" and r["findings"] == []


@pytest.mark.parametrize("why", [dict(gitleaks_exit=1), dict(installed="failure")])
def test_could_not_run_on_block_stops(workflow, tmp_path, why):
    p, r, out, summary = run(workflow, tmp_path, "block", **why)
    assert p.returncode != 0
    assert r["status"] == "didnt-run" and r["blocked"] is True
    assert "couldn't run" in p.stdout


@pytest.mark.parametrize("why", [dict(gitleaks_exit=1), dict(installed="failure")])
def test_could_not_run_on_warn_goes_through_with_a_warning(workflow, tmp_path, why):
    p, r, out, summary = run(workflow, tmp_path, "warn", **why)
    assert p.returncode == 0
    assert r["status"] == "didnt-run" and r["blocked"] is False
    assert "::warning" in p.stdout and "couldn't run" in p.stdout


def test_unknown_mode_stops(workflow, tmp_path):
    step = scan_script(workflow)
    p = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, capture_output=True, text=True,
                       env={**os.environ, "MODE": "maybe", "INSTALLED": "success",
                            "GITHUB_OUTPUT": str(tmp_path / "o"), "GITHUB_STEP_SUMMARY": str(tmp_path / "s")})
    assert p.returncode != 0 and "off, warn or block" in p.stdout


def test_results_kept_for_backstage_even_when_blocked(workflow):
    steps = workflow["jobs"]["leaked-secrets"]["steps"]
    upload = next(s for s in steps if "upload-artifact" in s.get("uses", ""))
    assert upload["if"] == "always()"
    assert upload["with"]["name"] == "security-results-leaked-secrets"


def test_scans_the_whole_history(workflow):
    steps = workflow["jobs"]["leaked-secrets"]["steps"]
    checkout = next(s for s in steps if "actions/checkout" in s.get("uses", ""))
    assert checkout["with"]["fetch-depth"] == 0
    assert "gitleaks git" in scan_script(workflow)["run"]


def test_on_a_pull_request_only_its_own_changes_are_scanned(workflow, tmp_path):
    # So a find points at what this pull request adds, and an old secret already in the
    # history doesn't fail every pull request (the release still checks the whole history).
    env = scan_script(workflow)["env"]
    assert env["CHANGES"] == ("${{ github.event_name == 'pull_request' && format('{0}..{1}', "
                              "github.event.pull_request.base.sha, github.event.pull_request.head.sha) || '' }}")
    p, r, out, summary = run(workflow, tmp_path, "block", changes="aaa..bbb")
    assert "--log-opts=aaa..bbb" in (tmp_path / "args").read_text().splitlines()
    assert "this pull request's changes" in summary


def test_on_main_the_whole_history_is_scanned(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "block")
    assert not any(a.startswith("--log-opts") for a in (tmp_path / "args").read_text().splitlines())
    assert "whole history" in summary
