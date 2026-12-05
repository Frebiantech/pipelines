"""How the vulnerable-packages check behaves in each mode, with a stand-in for trivy.

Exit codes from the real trivy (run with --exit-code 2): 0 nothing found, 2 found,
anything else means it broke (including a failed vulnerability DB download).
On block, only HIGH or CRITICAL findings with a fixed version available stop the
release; unfixed or MEDIUM findings go through with a warning. A check on block that
couldn't run — or produced an unreadable report — must stop the release: 'couldn't
check' never looks like 'passed'."""
import json
import os
import subprocess

import pytest

MIXED_REPORT = {
    "Results": [
        {
            "Target": "package-lock.json",
            "Class": "lang-pkgs",
            "Type": "npm",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2021-23337",
                    "PkgName": "lodash",
                    "InstalledVersion": "4.17.15",
                    "FixedVersion": "4.17.21",
                    "Severity": "HIGH",
                    "Title": "nodejs-lodash: command injection via template",
                },
                {
                    "VulnerabilityID": "CVE-2023-37466",
                    "PkgName": "vm2",
                    "InstalledVersion": "3.9.19",
                    "FixedVersion": "3.10.0",
                    "Severity": "CRITICAL",
                    "Title": "vm2 sandbox escape",
                },
                {
                    "VulnerabilityID": "CVE-2024-21490",
                    "PkgName": "angular",
                    "InstalledVersion": "1.8.3",
                    "Severity": "HIGH",
                    "Title": "angular: Inefficient Regular Expression Complexity",
                },
                {
                    "VulnerabilityID": "CVE-2020-28500",
                    "PkgName": "lodash",
                    "InstalledVersion": "4.17.15",
                    "FixedVersion": "4.17.21",
                    "Severity": "MEDIUM",
                    "Title": "lodash: ReDoS in toNumber",
                },
            ],
        }
    ]
}

EXPECTED_MIXED_FINDINGS = [
    {
        "id": "CVE-2021-23337",
        "package": "lodash",
        "installed": "4.17.15",
        "fixed": "4.17.21",
        "severity": "HIGH",
        "file": "package-lock.json",
        "title": "nodejs-lodash: command injection via template",
    },
    {
        "id": "CVE-2023-37466",
        "package": "vm2",
        "installed": "3.9.19",
        "fixed": "3.10.0",
        "severity": "CRITICAL",
        "file": "package-lock.json",
        "title": "vm2 sandbox escape",
    },
    {
        "id": "CVE-2024-21490",
        "package": "angular",
        "installed": "1.8.3",
        "fixed": None,
        "severity": "HIGH",
        "file": "package-lock.json",
        "title": "angular: Inefficient Regular Expression Complexity",
    },
    {
        "id": "CVE-2020-28500",
        "package": "lodash",
        "installed": "4.17.15",
        "fixed": "4.17.21",
        "severity": "MEDIUM",
        "file": "package-lock.json",
        "title": "lodash: ReDoS in toNumber",
    },
]

NO_FIX_SERIOUS_REPORT = {
    "Results": [
        {
            "Target": "package-lock.json",
            "Class": "lang-pkgs",
            "Type": "npm",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-21490",
                    "PkgName": "angular",
                    "InstalledVersion": "1.8.3",
                    "Severity": "HIGH",
                    "Title": "angular: Inefficient Regular Expression Complexity",
                },
                {
                    "VulnerabilityID": "CVE-2017-5941",
                    "PkgName": "node-serialize",
                    "InstalledVersion": "0.0.4",
                    "FixedVersion": "",
                    "Severity": "CRITICAL",
                    "Title": "Code Execution through IIFE in node-serialize",
                },
            ],
        }
    ]
}

MEDIUM_ONLY_REPORT = {
    "Results": [
        {
            "Target": "requirements.txt",
            "Class": "lang-pkgs",
            "Type": "pip",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-35195",
                    "PkgName": "requests",
                    "InstalledVersion": "2.31.0",
                    "FixedVersion": "2.32.0",
                    "Severity": "MEDIUM",
                    "Title": "Requests Session object does not verify requests after verify=False",
                }
            ],
        }
    ]
}

NSWG_PLACEHOLDER_REPORT = {
    "Results": [
        {
            "Target": "package-lock.json",
            "Class": "lang-pkgs",
            "Type": "npm",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "NSWG-ECO-311",
                    "PkgName": "node-serialize",
                    "InstalledVersion": "0.0.4",
                    "FixedVersion": "<0.0.0",
                    "Severity": "CRITICAL",
                    "Title": "Code Execution through IIFE",
                }
            ],
        }
    ]
}

MISSING_FIELDS_REPORT = {
    "Results": [
        {
            "Target": "package-lock.json",
            "Vulnerabilities": [{"VulnerabilityID": "CVE-2021-23337"}],
        }
    ]
}


def scan_script(workflow):
    steps = workflow["jobs"]["vulnerable-packages"]["steps"]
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
    results = json.loads((workdir / "security-results" / "vulnerable-packages.json").read_text())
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
    assert env["MODE"] == "${{ inputs.vulnerable-packages }}"
    assert env["INSTALLED"] == "${{ steps.install.outcome }}"
    assert env["CHANGES"] == (
        "${{ github.event_name == 'pull_request' && format('{0}..{1}', "
        "github.event.pull_request.base.sha, github.event.pull_request.head.sha) || '' }}"
    )


def test_default_is_block_and_output_wired(workflow):
    inp = workflow["on"]["workflow_call"]["inputs"]["vulnerable-packages"]
    assert inp["default"] == "block" and inp["type"] == "string"
    out = workflow["on"]["workflow_call"]["outputs"]["vulnerable-packages"]
    assert out["value"] == "${{ jobs.vulnerable-packages.outputs.status }}"
    job = workflow["jobs"]["vulnerable-packages"]
    assert job["name"] == "Vulnerable packages"
    assert job["outputs"]["status"] == "${{ steps.scan.outputs.status }}"


def test_install_step_is_pinned_checksum_checked_and_continues_on_error(workflow):
    steps = workflow["jobs"]["vulnerable-packages"]["steps"]
    install = next(s for s in steps if s.get("id") == "install")
    assert install["if"] == "inputs.vulnerable-packages != 'off'"
    assert install["continue-on-error"] is True
    script = install["run"]
    assert "aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz" in script
    assert "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6" in script
    assert "sha256sum -c" in script
    assert "latest" not in script.lower()


def test_nothing_found_passes(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "block")
    assert p.returncode == 0
    assert r == {
        "check": "vulnerable-packages",
        "mode": "block",
        "status": "passed",
        "blocked": False,
        "findings": [],
    }
    assert "status=passed" in out
    assert "passed" in summary


def test_serious_fixable_on_block_stops_and_distinguishes_block_vs_warn(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "block", trivy_exit=2, report_data=MIXED_REPORT)
    assert p.returncode != 0
    assert r["status"] == "found" and r["blocked"] is True
    assert r["findings"] == EXPECTED_MIXED_FINDINGS
    lines = p.stdout.splitlines()
    # Fixable HIGH and CRITICAL are errors; unfixed HIGH and fixable MEDIUM are warnings.
    assert any(l.startswith("::error") and "CVE-2021-23337" in l for l in lines)
    assert any(l.startswith("::error") and "CVE-2023-37466" in l for l in lines)
    assert any(l.startswith("::warning") and "CVE-2024-21490" in l for l in lines)
    assert not any(l.startswith("::error") and "CVE-2024-21490" in l for l in lines)
    assert any(l.startswith("::warning") and "CVE-2020-28500" in l for l in lines)
    assert not any(l.startswith("::error") and "CVE-2020-28500" in l for l in lines)
    assert "blocked" in summary.lower()
    # Summary table shows which findings block and which only warn.
    summary_lines = summary.splitlines()
    assert any("CVE-2021-23337" in l and "block" in l.lower() for l in summary_lines)
    assert any("CVE-2024-21490" in l and "warn" in l.lower() for l in summary_lines)
    assert any("CVE-2020-28500" in l and "warn" in l.lower() for l in summary_lines)
    assert "status=found" in out


def test_no_fix_serious_only_on_block_warns_and_goes_through(workflow, tmp_path):
    p, r, out, summary = run(
        workflow, tmp_path, "block", trivy_exit=2, report_data=NO_FIX_SERIOUS_REPORT
    )
    assert p.returncode == 0
    assert r["status"] == "found" and r["blocked"] is False
    assert all(f["fixed"] is None for f in r["findings"])
    assert "::warning" in p.stdout and "CVE-2024-21490" in p.stdout
    assert "::error" not in p.stdout
    assert "**blocked**" not in summary.lower()
    assert "status=found" in out


def test_medium_only_on_block_warns_and_goes_through(workflow, tmp_path):
    p, r, out, summary = run(
        workflow, tmp_path, "block", trivy_exit=2, report_data=MEDIUM_ONLY_REPORT
    )
    assert p.returncode == 0
    assert r["status"] == "found" and r["blocked"] is False
    assert "::warning" in p.stdout and "CVE-2024-35195" in p.stdout
    assert "::error" not in p.stdout
    assert "**blocked**" not in summary.lower()
    assert "status=found" in out


def test_nswg_placeholder_fixed_version_treated_as_no_fix(workflow, tmp_path):
    p, r, out, summary = run(
        workflow, tmp_path, "block", trivy_exit=2, report_data=NSWG_PLACEHOLDER_REPORT
    )
    assert p.returncode == 0
    assert r["status"] == "found" and r["blocked"] is False
    assert r["findings"][0]["fixed"] is None
    assert "::warning" in p.stdout and "::error" not in p.stdout


def test_found_on_warn_goes_through_with_a_warning(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "warn", trivy_exit=2, report_data=MIXED_REPORT)
    assert p.returncode == 0
    assert r["status"] == "found" and r["blocked"] is False
    assert r["findings"] == EXPECTED_MIXED_FINDINGS
    assert "::warning" in p.stdout and "CVE-2021-23337" in p.stdout
    assert "::error" not in p.stdout
    assert "status=found" in out


def test_off_does_not_scan(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "off", trivy_exit=2, report_data=MIXED_REPORT)
    assert p.returncode == 0
    assert r == {
        "check": "vulnerable-packages",
        "mode": "off",
        "status": "off",
        "blocked": False,
        "findings": [],
    }
    assert not (tmp_path / "args").exists(), "trivy should never run when mode is off"
    assert "status=off" in out


FAILURE_MODES = [
    pytest.param(dict(trivy_exit=1), id="crash-or-db-download-failed"),
    pytest.param(dict(installed="failure"), id="install-failed"),
    pytest.param(dict(trivy_exit=2, raw_report="{not valid json"), id="corrupt-report-on-found"),
    pytest.param(dict(trivy_exit=0, raw_report="{not valid json"), id="corrupt-report-on-zero"),
    pytest.param(dict(trivy_exit=2, write_report=False), id="missing-report-on-found"),
    pytest.param(dict(trivy_exit=0, write_report=False), id="missing-report-on-zero"),
    pytest.param(dict(trivy_exit=2, report_data=MISSING_FIELDS_REPORT), id="malformed-finding"),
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
    pkg_upload = next(
        s for s in workflow["jobs"]["vulnerable-packages"]["steps"]
        if "upload-artifact" in s.get("uses", "")
    )
    setup_upload = next(
        s for s in workflow["jobs"]["setup-files"]["steps"]
        if "upload-artifact" in s.get("uses", "")
    )
    secrets_upload = next(
        s for s in workflow["jobs"]["leaked-secrets"]["steps"]
        if "upload-artifact" in s.get("uses", "")
    )
    assert pkg_upload["if"] == "always()"
    assert pkg_upload["with"]["name"] == "security-results-vulnerable-packages"
    assert pkg_upload["with"]["name"] not in {
        setup_upload["with"]["name"],
        secrets_upload["with"]["name"],
    }


def test_no_image_scanning_in_workflow(workflow):
    script = scan_script(workflow)["run"]
    assert "trivy fs" in script
    assert "--scanners vuln" in script
    assert "trivy image" not in script


def test_on_a_pull_request_only_changed_dependency_lists_are_scanned(workflow, tmp_path):
    repo = tmp_path / "repo"
    git = init_repo(repo)
    (repo / "old").mkdir()
    (repo / "old" / "package-lock.json").write_text('{"name":"old","lockfileVersion":3}\n')
    git("add", ".")
    git("commit", "-m", "base")
    base = git("rev-parse", "HEAD")

    (repo / "pr").mkdir()
    (repo / "pr" / "package-lock.json").write_text('{"name":"pr","lockfileVersion":3}\n')
    (repo / "pr" / "app.js").write_text("console.log('hi');\n")
    git("add", ".")
    git("commit", "-m", "pr change")
    head = git("rev-parse", "HEAD")

    p, r, out, summary = run(workflow, tmp_path, "block", changes=f"{base}..{head}", cwd=repo)
    assert p.returncode == 0
    scanned = (tmp_path / "scanned_files").read_text().splitlines()
    assert scanned == ["./pr/package-lock.json"]
    assert "this pull request's changes" in summary


def test_on_a_pull_request_changing_go_sum_stages_sibling_go_mod(workflow, tmp_path):
    repo = tmp_path / "repo"
    git = init_repo(repo)
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.21\n")
    (repo / "go.sum").write_text("")
    git("add", ".")
    git("commit", "-m", "base")
    base = git("rev-parse", "HEAD")

    (repo / "go.sum").write_text("golang.org/x/net v0.10.0 h1:abc=\n")
    git("add", ".")
    git("commit", "-m", "update go.sum")
    head = git("rev-parse", "HEAD")

    p, r, out, summary = run(workflow, tmp_path, "block", changes=f"{base}..{head}", cwd=repo)
    assert p.returncode == 0
    scanned = (tmp_path / "scanned_files").read_text().splitlines()
    assert scanned == ["./go.mod", "./go.sum"]


def test_on_a_pull_request_with_no_dependency_list_changes_passes_without_scanning(workflow, tmp_path):
    repo = tmp_path / "repo"
    git = init_repo(repo)
    (repo / "package-lock.json").write_text('{"name":"app","lockfileVersion":3}\n')
    (repo / "README.md").write_text("hello\n")
    git("add", ".")
    git("commit", "-m", "base")
    base = git("rev-parse", "HEAD")

    (repo / "README.md").write_text("hello world\n")
    git("add", ".")
    git("commit", "-m", "docs only")
    head = git("rev-parse", "HEAD")

    p, r, out, summary = run(
        workflow, tmp_path, "block", trivy_exit=2, report_data=MIXED_REPORT,
        changes=f"{base}..{head}", cwd=repo,
    )
    assert p.returncode == 0
    assert r["status"] == "passed" and r["blocked"] is False and r["findings"] == []
    assert not (tmp_path / "args").exists(), "trivy should not run when no dependency list changed"
    assert "no dependency lists changed" in summary.lower()
    assert "this pull request's changes" in summary


def test_on_a_pull_request_with_only_deleted_dependency_list_passes(workflow, tmp_path):
    repo = tmp_path / "repo"
    git = init_repo(repo)
    (repo / "requirements.txt").write_text("pytest==9.0.2\n")
    git("add", ".")
    git("commit", "-m", "base")
    base = git("rev-parse", "HEAD")

    (repo / "requirements.txt").unlink()
    git("add", "-A")
    git("commit", "-m", "delete requirements")
    head = git("rev-parse", "HEAD")

    p, r, out, summary = run(workflow, tmp_path, "block", changes=f"{base}..{head}", cwd=repo)
    assert p.returncode == 0
    assert r["status"] == "passed" and r["findings"] == []
    assert "no dependency lists changed" in summary.lower()


def test_on_a_pull_request_if_git_diff_fails_counts_as_didnt_run(workflow, tmp_path):
    repo = tmp_path / "repo"
    init_repo(repo)
    p, r, out, summary = run(workflow, tmp_path, "block", changes="deadbeef..cafebabe", cwd=repo)
    assert p.returncode != 0
    assert r["status"] == "didnt-run" and r["blocked"] is True


def test_on_main_all_files_are_scanned(workflow, tmp_path):
    p, r, out, summary = run(workflow, tmp_path, "block")
    assert p.returncode == 0
    args = (tmp_path / "args").read_text().splitlines()
    assert args[0] == "fs"
    assert "--scanners" in args and "vuln" in args
    assert args[-1] == "."
    assert "--skip-check-update" in args
    assert "--disable-telemetry" in args
    assert "--skip-version-check" in args
    assert "--severity" in args and "MEDIUM,HIGH,CRITICAL" in args
    assert "all files" in summary


@pytest.mark.parametrize("mode,code", [("block", 1), ("warn", 0)])
def test_a_crash_while_sorting_the_finds_never_counts_as_passed(workflow, tmp_path, mode, code):
    # A report that passes the first read but breaks the step that sorts finds (a Title that
    # isn't text): on block the release stops, and it's never shown as passed.
    report = {"Results": [{"Target": "package-lock.json", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-9", "PkgName": "lodash", "InstalledVersion": "4.17.15",
        "Severity": "HIGH", "FixedVersion": "4.17.21", "Title": 123}]}]}
    p = run(workflow, tmp_path, mode, trivy_exit=2, report_data=report)[0]
    assert p.returncode == code
    assert "couldn't" in p.stdout
    assert "status=passed" not in (tmp_path / "out").read_text()
