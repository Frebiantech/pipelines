"""How the risky setup-files check behaves in each mode, with a stand-in for trivy.

Exit codes from the real trivy (run with --exit-code 2): 0 nothing found, 2 found,
anything else means it broke. A check on block that couldn't run — or produced an
unreadable report — must stop the release: 'couldn't check' never looks like 'passed'."""
import json
import os
import subprocess

import pytest

FINDINGS_REPORT = {
    "Results": [
        {
            "Target": "Dockerfile",
            "Class": "config",
            "Type": "dockerfile",
            "Misconfigurations": [
                {
                    "ID": "DS-0002",
                    "Severity": "HIGH",
                    "Title": "Image user should not be 'root'",
                    "CauseMetadata": {"Provider": "Dockerfile"},
                }
            ],
        },
        {
            "Target": "k8s/pod.yaml",
            "Class": "config",
            "Type": "kubernetes",
            "Misconfigurations": [
                {
                    "ID": "KSV-0017",
                    "Severity": "HIGH",
                    "Title": "Privileged",
                    "CauseMetadata": {"StartLine": 7},
                }
            ],
        },
    ]
}

EXPECTED_FINDINGS = [
    {
        "rule": "DS-0002",
        "severity": "HIGH",
        "file": "Dockerfile",
        "line": 1,
        "title": "Image user should not be 'root'",
    },
    {
        "rule": "KSV-0017",
        "severity": "HIGH",
        "file": "k8s/pod.yaml",
        "line": 7,
        "title": "Privileged",
    },
]


def scan_script(workflow):
    steps = workflow["jobs"]["setup-files"]["steps"]
    return next(s for s in steps if s.get("id") == "scan")


def run(workflow, tmp_path, mode, trivy_exit=0, report_data=None, raw_report=None,
        write_report=True, installed="success", changes="", cwd=None):
    step = scan_script(workflow)
    workdir = cwd or tmp_path
    fake = tmp_path / "bin" / "trivy"
    fake.parent.mkdir(exist_ok=True)
    if raw_report is not None:
        payload = raw_report
    else:
        payload = json.dumps(report_data if report_data is not None else {"Results": []})
    payload_file = tmp_path / "fake-trivy-payload"
    payload_file.write_text(payload)
    # Records args and target directory files, writes --output report if asked, then exits.
    write_cmd = f'cp "{payload_file}" "$OUT"' if write_report else ":"
    fake.write_text(f"""#!/bin/sh
printf '%s\\n' "$@" > "{tmp_path}/args"
OUT=""
LAST=""
while [ $# -gt 0 ]; do
  if [ "$1" = --output ]; then OUT="$2"; shift; fi
  LAST="$1"
  shift
done
if [ -d "$LAST" ]; then
  (cd "$LAST" && find . -type f -not -path './.git/*' | sort) > "{tmp_path}/scanned_files"
fi
[ -n "$OUT" ] && {write_cmd}
exit {trivy_exit}
""")
    fake.chmod(0o755)
    out, summary = tmp_path / "out", tmp_path / "summary"
    env = {
        **os.environ,
        "PATH": f"{fake.parent}:{os.environ['PATH']}",
        "MODE": mode,
        "INSTALLED": installed,
        "CHANGES": changes,
        "GITHUB_OUTPUT": str(out),
        "GITHUB_STEP_SUMMARY": str(summary),
    }
    p = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=workdir, env=env,
                       capture_output=True, text=True)
    results = json.loads((workdir / "security-results" / "setup-files.json").read_text())
    return p, results, out.read_text(), summary.read_text()


def init_repo(repo_dir):
    repo_dir.mkdir(exist_ok=True)
    git = lambda *args: subprocess.run(
        ["git", *args], cwd=repo_dir, check=True, capture_output=True, text=True,
        env={**os.environ, "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "t@example.com",
             "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "t@example.com"},
    ).stdout.strip()
    git("init")
    return git


def test_scan_step_gets_mode_install_outcome_and_changes(workflow):
    env = scan_script(workflow)["env"]
    assert env["MODE"] == "${{ inputs.setup-files }}"
    assert env["INSTALLED"] == "${{ steps.install.outcome }}"
    assert env["CHANGES"] == (
        "${{ github.event_name == 'pull_request' && format('{0}..{1}', "
        "github.event.pull_request.base.sha, github.event.pull_request.head.sha) || '' }}"
    )


def test_default_is_warn_and_output_wired(workflow):
    inp = workflow["on"]["workflow_call"]["inputs"]["setup-files"]
    assert inp["default"] == "warn" and inp["type"] == "string"
    out = workflow["on"]["workflow_call"]["outputs"]["setup-files"]
    assert out["value"] == "${{ jobs.setup-files.outputs.status }}"
    job = workflow["jobs"]["setup-files"]
    assert job["name"] == "Risky setup files"
    assert job["outputs"]["status"] == "${{ steps.scan.outputs.status }}"


def test_install_step_is_pinned_checksum_checked_and_continues_on_error(workflow):
    steps = workflow["jobs"]["setup-files"]["steps"]
    install = next(s for s in steps if s.get("id") == "install")
    assert install["if"] == "inputs.setup-files != 'off'"
    assert install["continue-on-error"] is True
    script = install["run"]
    assert "aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz" in script
    assert "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6" in script
    assert "sha256sum -c" in script
    assert "latest" not in script.lower()


def test_nothing_found_passes(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "block")
    assert p.returncode == 0
    assert r == {"check": "setup-files", "mode": "block", "status": "passed", "blocked": False, "findings": []}
    assert "status=passed" in out
    assert "passed" in summary


def test_found_on_block_stops_and_says_why(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "block", trivy_exit=2, report_data=FINDINGS_REPORT)
    assert p.returncode != 0
    assert r["status"] == "found" and r["blocked"] is True
    assert r["findings"] == EXPECTED_FINDINGS
    assert "::error" in p.stdout and "Dockerfile" in p.stdout and "DS-0002" in p.stdout
    assert "k8s/pod.yaml" in p.stdout and "KSV-0017" in p.stdout
    assert "blocked" in summary.lower()
    assert "status=found" in out


def test_found_on_warn_goes_through_with_a_warning(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "warn", trivy_exit=2, report_data=FINDINGS_REPORT)
    assert p.returncode == 0
    assert r["status"] == "found" and r["blocked"] is False
    assert r["findings"] == EXPECTED_FINDINGS
    assert "::warning" in p.stdout and "Dockerfile" in p.stdout and "DS-0002" in p.stdout
    assert "status=found" in out


def test_off_does_not_scan(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "off", trivy_exit=2, report_data=FINDINGS_REPORT)
    assert p.returncode == 0
    assert r == {"check": "setup-files", "mode": "off", "status": "off", "blocked": False, "findings": []}
    assert not (tmp_path / "args").exists(), "trivy should never run when mode is off"
    assert "status=off" in out


FAILURE_MODES = [
    pytest.param(dict(trivy_exit=1), id="crash"),
    pytest.param(dict(installed="failure"), id="install-failed"),
    pytest.param(dict(trivy_exit=2, raw_report="{not valid json"), id="corrupt-report-on-found"),
    pytest.param(dict(trivy_exit=0, raw_report="{not valid json"), id="corrupt-report-on-zero"),
    pytest.param(dict(trivy_exit=2, write_report=False), id="missing-report-on-found"),
    pytest.param(dict(trivy_exit=0, write_report=False), id="missing-report-on-zero"),
]


@pytest.mark.parametrize("why", FAILURE_MODES)
def test_could_not_run_on_block_stops(workflow, tmp_path, why):
    p, r, out, summary = run(workflow, tmp_path, "block", **why)
    assert p.returncode != 0
    assert r["status"] == "didnt-run" and r["blocked"] is True
    assert "status=didnt-run" in out
    assert "::error" in p.stdout and "couldn't run" in p.stdout


@pytest.mark.parametrize("why", FAILURE_MODES)
def test_could_not_run_on_warn_goes_through_with_a_warning(workflow, tmp_path, why):
    p, r, out, summary = run(workflow, tmp_path, "warn", **why)
    assert p.returncode == 0
    assert r["status"] == "didnt-run" and r["blocked"] is False
    assert "status=didnt-run" in out
    assert "::warning" in p.stdout and "couldn't run" in p.stdout


def test_unknown_mode_stops(workflow, tmp_path):
    step = scan_script(workflow)
    p = subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "MODE": "maybe",
            "INSTALLED": "success",
            "GITHUB_OUTPUT": str(tmp_path / "o"),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "s"),
        },
    )
    assert p.returncode != 0 and "off, warn or block" in p.stdout


def test_results_kept_for_backstage_in_own_artifact(workflow):
    setup_upload = next(
        s for s in workflow["jobs"]["setup-files"]["steps"] if "upload-artifact" in s.get("uses", "")
    )
    secrets_upload = next(
        s for s in workflow["jobs"]["leaked-secrets"]["steps"] if "upload-artifact" in s.get("uses", "")
    )
    assert setup_upload["if"] == "always()"
    assert setup_upload["with"]["name"] == "security-results-setup-files"
    assert setup_upload["with"]["name"] != secrets_upload["with"]["name"]


def test_on_a_pull_request_only_its_own_changes_are_scanned(workflow, tmp_path):
    repo = tmp_path / "repo"
    git = init_repo(repo)
    (repo / "old").mkdir()
    (repo / "old" / "Dockerfile").write_text("FROM alpine\n")
    git("add", ".")
    git("commit", "-m", "base")
    base = git("rev-parse", "HEAD")

    (repo / "pr").mkdir()
    (repo / "pr" / "Dockerfile").write_text("FROM nginx:1.27\n")
    git("add", ".")
    git("commit", "-m", "pr change")
    head = git("rev-parse", "HEAD")

    p, r, out, summary = run(workflow, tmp_path, "warn", changes=f"{base}..{head}", cwd=repo)
    assert p.returncode == 0
    scanned = (tmp_path / "scanned_files").read_text().splitlines()
    assert scanned == ["./pr/Dockerfile"]
    assert "this pull request's changes" in summary


def test_on_a_pull_request_with_only_deleted_files_passes(workflow, tmp_path):
    repo = tmp_path / "repo"
    git = init_repo(repo)
    (repo / "Dockerfile").write_text("FROM alpine\n")
    git("add", ".")
    git("commit", "-m", "base")
    base = git("rev-parse", "HEAD")

    (repo / "Dockerfile").unlink()
    git("add", "-A")
    git("commit", "-m", "delete file")
    head = git("rev-parse", "HEAD")

    p, r, out, summary = run(workflow, tmp_path, "block", changes=f"{base}..{head}", cwd=repo)
    assert p.returncode == 0
    assert r["status"] == "passed" and r["findings"] == []
    assert "this pull request's changes" in summary


def test_on_a_pull_request_if_git_diff_fails_counts_as_didnt_run(workflow, tmp_path):
    repo = tmp_path / "repo"
    init_repo(repo)
    p, r, out, summary = run(workflow, tmp_path, "block", changes="deadbeef..cafebabe", cwd=repo)
    assert p.returncode != 0
    assert r["status"] == "didnt-run" and r["blocked"] is True


def test_on_main_all_files_are_scanned(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "warn")
    assert p.returncode == 0
    args = (tmp_path / "args").read_text().splitlines()
    assert args[-1] == "."
    assert "--skip-check-update" in args
    assert "--disable-telemetry" in args
    assert "--severity" in args and "MEDIUM,HIGH,CRITICAL" in args
    assert "all files" in summary
