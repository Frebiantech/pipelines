"""How the vulnerable image check behaves, with a stand-in for trivy.

The image check runs after an image is built and before it reaches dev. It shares the
vulnerable-packages setting (spec: "Vulnerable packages and images": block if serious and a
fix exists; warn otherwise). Serious means HIGH or CRITICAL. trivy runs without --exit-code,
so any non-zero exit means it broke (or couldn't get its database): never shown as passed."""
import json
import os
import subprocess

import pytest

from conftest import ROOT, load

IMAGE_WORKFLOW = ROOT / ".github/workflows/image-check.yml"


def vuln(vid, pkg, sev, fixed="", installed="1.0"):
    v = {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": installed,
         "Severity": sev, "Title": f"{pkg} problem"}
    if fixed:
        v["FixedVersion"] = fixed
    return v


SERIOUS_WITH_FIX = {"Results": [{"Target": "app (alpine 3.22)", "Vulnerabilities": [
    vuln("CVE-1", "libssl3", "HIGH", fixed="3.5.10-r0"),
    vuln("CVE-2", "busybox", "MEDIUM", fixed="1.37.0-r32"),
]}]}
NO_FIX_ONLY = {"Results": [{"Target": "app (alpine 3.22)", "Vulnerabilities": [
    vuln("CVE-3", "zlib", "CRITICAL"),
    vuln("CVE-4", "musl", "MEDIUM", fixed="1.2.6"),
]}]}
CLEAN = {"Results": [{"Target": "app (alpine 3.22)", "Vulnerabilities": None}]}


@pytest.fixture
def wf():
    return load(IMAGE_WORKFLOW)


def scan_step(wf):
    return next(s for s in wf["jobs"]["vulnerable-image"]["steps"] if s.get("id") == "scan")


def run(wf, tmp_path, mode="block", report=CLEAN, trivy_exit=0, raw=None, installed="success",
        image="", artifact="image", got="success", platform="", tar=True, stderr=""):
    fake = tmp_path / "bin" / "trivy"
    fake.parent.mkdir(exist_ok=True)
    payload = tmp_path / "payload"
    payload.write_text(raw if raw is not None else json.dumps(report))
    fake.write_text(f"""#!/bin/sh
printf '%s\\n' "$@" > "{tmp_path}/args"
OUT=""
while [ $# -gt 0 ]; do [ "$1" = --output ] && OUT="$2"; shift; done
[ -n "$OUT" ] && cp "{payload}" "$OUT"
[ -n {json.dumps(stderr)} ] && printf '%s\\n' {json.dumps(stderr)} >&2
exit {trivy_exit}
""")
    fake.chmod(0o755)
    work = tmp_path / "work"
    work.mkdir()
    if tar:
        (work / "image-download").mkdir()
        (work / "image-download" / "image.tar").write_text("fake image")
    out, summary = tmp_path / "out", tmp_path / "summary"
    env = {**os.environ, "PATH": f"{fake.parent}:{os.environ['PATH']}", "MODE": mode,
           "INSTALLED": installed, "IMAGE": image, "ARTIFACT": artifact, "GOT": got,
           "PLATFORM": platform, "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary)}
    p = subprocess.run(["bash", "-e", "-c", scan_step(wf)["run"]], cwd=work, env=env,
                       capture_output=True, text=True)
    res_file = work / "security-results" / "vulnerable-image.json"
    results = json.loads(res_file.read_text()) if res_file.exists() else None
    args = (tmp_path / "args").read_text().splitlines() if (tmp_path / "args").exists() else []
    return p, results, out.read_text() if out.exists() else "", \
        summary.read_text() if summary.exists() else "", args


# --- shape: a shared pipeline, like security-checks.yml ---

def test_is_a_shared_pipeline_that_only_reads(wf):
    assert list(wf["on"]) == ["workflow_call"]
    assert "secrets" not in (wf["on"]["workflow_call"] or {})
    assert wf["permissions"] == {"contents": "read"}
    for job in wf["jobs"].values():
        assert job.get("permissions", {"contents": "read"}) == {"contents": "read"}


def test_inputs_outputs_and_default_block(wf):
    inputs = wf["on"]["workflow_call"]["inputs"]
    assert inputs["vulnerable-packages"]["default"] == "block"
    assert inputs["vulnerable-packages"]["type"] == "string"
    assert {"image", "image-artifact", "platform"} <= set(inputs)
    assert wf["on"]["workflow_call"]["outputs"]["vulnerable-image"]["value"] == \
        "${{ jobs.vulnerable-image.outputs.status }}"
    job = wf["jobs"]["vulnerable-image"]
    assert job["name"] == "Vulnerable image"
    assert job["outputs"]["status"] == "${{ steps.scan.outputs.status }}"


def test_scanner_is_the_pinned_checksummed_trivy(wf):
    install = next(s for s in wf["jobs"]["vulnerable-image"]["steps"] if s.get("id") == "install")
    assert install["continue-on-error"] is True
    assert "trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz" in install["run"]
    assert "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6" in install["run"]
    assert "sha256sum -c" in install["run"]


def test_image_built_from_code_comes_as_an_artifact_never_a_registry_login(wf):
    steps = wf["jobs"]["vulnerable-image"]["steps"]
    dl = next(s for s in steps if s.get("id") == "download")
    assert dl["uses"].startswith("actions/download-artifact@")
    assert dl["with"]["name"] == "${{ inputs.image-artifact }}"
    assert dl["continue-on-error"] is True
    text = IMAGE_WORKFLOW.read_text()
    assert "login" not in text and "github.token" not in text and "GITHUB_TOKEN" not in text


def test_results_kept_in_their_own_artifact(wf):
    up = wf["jobs"]["vulnerable-image"]["steps"][-1]
    assert up["if"] == "always()"
    assert up["with"]["name"] == "security-results-vulnerable-image"


# --- behaviour ---

def test_off_does_not_scan(wf, tmp_path):
    p, r, out, summary, args = run(wf, tmp_path, mode="off")
    assert p.returncode == 0 and args == []
    assert r["status"] == "off" and "status=off" in out


def test_rejects_unknown_mode(wf, tmp_path):
    p, *_ = run(wf, tmp_path, mode="strict")
    assert p.returncode == 1 and "must be off, warn or block" in p.stdout


def test_clean_image_passes(wf, tmp_path):
    p, r, out, summary, args = run(wf, tmp_path)
    assert p.returncode == 0
    assert r == {"check": "vulnerable-image", "mode": "block", "status": "passed",
                 "blocked": False, "findings": []}
    assert "passed" in summary


def test_scans_the_built_image_archive(wf, tmp_path):
    p, r, out, summary, args = run(wf, tmp_path)
    assert args[0] == "image" and "--input" in args
    assert args[args.index("--input") + 1].endswith("image-download/image.tar")
    assert "--scanners" in args and args[args.index("--scanners") + 1] == "vuln"
    assert "--exit-code" not in args


def test_scans_a_named_image_for_the_given_chip(wf, tmp_path):
    p, r, out, summary, args = run(wf, tmp_path, image="hashicorp/http-echo:1.0.0", artifact="",
                                   platform="linux/arm64", tar=False)
    assert p.returncode == 0
    assert args[-1] == "hashicorp/http-echo:1.0.0" and "--input" not in args
    assert args[args.index("--platform") + 1] == "linux/arm64"


@pytest.mark.parametrize("image,artifact", [("", ""), ("nginx:1", "image")])
def test_needs_exactly_one_image(wf, tmp_path, image, artifact):
    p, r, *_ = run(wf, tmp_path, image=image, artifact=artifact)
    assert p.returncode == 1 and "exactly one" in p.stdout


def test_serious_with_a_fix_blocks(wf, tmp_path):
    p, r, out, summary, args = run(wf, tmp_path, report=SERIOUS_WITH_FIX)
    assert p.returncode == 1
    assert r["status"] == "found" and r["blocked"] is True
    assert {"id": "CVE-1", "package": "libssl3", "installed": "1.0", "fixed": "3.5.10-r0",
            "severity": "HIGH", "target": "app (alpine 3.22)", "title": "libssl3 problem",
            "blocks": True} in r["findings"]
    assert "::error::" in p.stdout and "blocked" in summary


def test_serious_with_no_fix_only_warns_on_block(wf, tmp_path):
    p, r, out, summary, args = run(wf, tmp_path, report=NO_FIX_ONLY)
    assert p.returncode == 0
    assert r["status"] == "found" and r["blocked"] is False
    assert all(not f["blocks"] for f in r["findings"])
    assert next(f for f in r["findings"] if f["id"] == "CVE-3")["fixed"] is None
    assert "::warning" in p.stdout and "::error" not in p.stdout


def test_warn_never_blocks(wf, tmp_path):
    p, r, out, summary, args = run(wf, tmp_path, mode="warn", report=SERIOUS_WITH_FIX)
    assert p.returncode == 0 and r["blocked"] is False and r["status"] == "found"
    assert "::warning" in p.stdout and "::error" not in p.stdout


def test_low_is_not_asked_for(wf, tmp_path):
    p, r, out, summary, args = run(wf, tmp_path)
    assert args[args.index("--severity") + 1] == "MEDIUM,HIGH,CRITICAL"


@pytest.mark.parametrize("case", [
    dict(installed="failure"),
    dict(trivy_exit=1),                       # crash, or its database couldn't be fetched
    dict(raw="not json"),                     # unreadable report
    dict(raw="[]"),                           # wrong shape
    dict(got="failure"),                      # the image archive couldn't be fetched
    dict(tar=False),                          # archive missing image.tar
])
def test_couldnt_run_blocks_on_block_and_warns_on_warn(wf, tmp_path, case):
    (tmp_path / "b").mkdir()
    (tmp_path / "w").mkdir()
    p, r, out, summary, args = run(wf, tmp_path / "b", mode="block", **case)
    assert p.returncode == 1 and r["status"] == "didnt-run" and r["blocked"] is True
    assert "couldn't run" in p.stdout
    p, r, out, summary, args = run(wf, tmp_path / "w", mode="warn", **case)
    assert p.returncode == 0 and r["status"] == "didnt-run" and r["blocked"] is False
    assert "::warning" in p.stdout
