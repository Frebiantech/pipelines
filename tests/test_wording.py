"""What the checks say, from the walkthrough on 16 Dec (platform-lab #54).

1. On a pull request there's no release: a stop says the pull request's check fails, and a
   warning says the check passes with a warning. On main, it's still the release.
2. When the image check can't run, it says why: a named image that can't be found points at its
   name in score.yaml, not at the scanner. Only a real scanner or database problem says so."""
import pytest

import test_image_check as img
import test_secrets_check as sec
import test_setup_files_check as setup
import test_vulnerable_packages_check as pkgs
from conftest import load

PR = "${{ github.event_name == 'pull_request' }}"


def found_on(check, workflow, wf, tmp_path, mode):
    if check == "leaked-secrets":
        return sec.run(workflow, tmp_path, mode, gitleaks_exit=2, findings=sec.FINDING)[0]
    if check == "setup-files":
        return setup.run(workflow, tmp_path, mode, trivy_exit=2, report_data=setup.FINDINGS_REPORT)[0]
    if check == "vulnerable-packages":
        return pkgs.run(workflow, tmp_path, mode, trivy_exit=2, report_data=pkgs.MIXED_REPORT)[0]
    return img.run(wf, tmp_path, mode=mode, report=img.SERIOUS_WITH_FIX)[0]


def couldnt_run(check, workflow, wf, tmp_path, mode):
    if check == "leaked-secrets":
        return sec.run(workflow, tmp_path, mode, installed="failure")[0]
    if check == "setup-files":
        return setup.run(workflow, tmp_path, mode, installed="failure")[0]
    if check == "vulnerable-packages":
        return pkgs.run(workflow, tmp_path, mode, installed="failure")[0]
    return img.run(wf, tmp_path, mode=mode, installed="failure")[0]


CHECKS = ["leaked-secrets", "setup-files", "vulnerable-packages", "vulnerable-image"]


@pytest.fixture
def wf():
    return load(img.IMAGE_WORKFLOW)


@pytest.mark.parametrize("check", CHECKS)
def test_every_check_knows_if_it_is_on_a_pull_request(check, workflow, wf):
    step = (setup.scan_script(workflow) if check == "setup-files" else
            sec.scan_script(workflow) if check == "leaked-secrets" else
            pkgs.scan_script(workflow) if check == "vulnerable-packages" else img.scan_step(wf))
    assert step["env"]["ON_PR"] == PR


@pytest.mark.parametrize("check", CHECKS)
@pytest.mark.parametrize("what", [found_on, couldnt_run])
def test_on_a_pull_request_a_stop_talks_about_the_pull_request(check, what, workflow, wf, tmp_path, monkeypatch):
    monkeypatch.setenv("ON_PR", "true")
    p = what(check, workflow, wf, tmp_path, "block")
    assert p.returncode != 0
    errors = [l for l in p.stdout.splitlines() if l.startswith("::error") and "check" in l]
    assert any("pull request" in l for l in errors), p.stdout
    assert "release" not in p.stdout.lower(), p.stdout


@pytest.mark.parametrize("check", CHECKS)
@pytest.mark.parametrize("what", [found_on, couldnt_run])
def test_on_a_pull_request_a_warning_talks_about_the_pull_request(check, what, workflow, wf, tmp_path, monkeypatch):
    monkeypatch.setenv("ON_PR", "true")
    p = what(check, workflow, wf, tmp_path, "warn")
    assert p.returncode == 0
    assert "pull request" in p.stdout, p.stdout
    assert "release" not in p.stdout.lower(), p.stdout


@pytest.mark.parametrize("check", CHECKS)
def test_on_main_it_is_still_the_release(check, workflow, wf, tmp_path, monkeypatch):
    monkeypatch.delenv("ON_PR", raising=False)
    p = found_on(check, workflow, wf, tmp_path, "block")
    assert "this release is stopped before dev" in p.stdout, p.stdout


# --- 2. the image check says why it couldn't run ---

def image_run(wf, tmp_path, stderr, mode="block", **kw):
    """The named image (not a built one), with trivy failing and printing stderr."""
    p = img.run(wf, tmp_path, mode=mode, artifact="", image="cgr.dev/chainguard/nginx:nope",
                trivy_exit=1, stderr=stderr, **kw)
    return p[0]


@pytest.mark.parametrize("stderr", [
    "FATAL Fatal error\trun error: image scan error: unable to find the specified image \"cgr.dev/chainguard/nginx:nope\"",
    "GET https://cgr.dev/v2/chainguard/nginx/manifests/nope: MANIFEST_UNKNOWN: manifest unknown",
    "remote error: GET https://cgr.dev/...: NAME_UNKNOWN: repository name not known to registry",
])
def test_a_missing_image_points_at_its_name_not_the_scanner(wf, tmp_path, stderr):
    p = image_run(wf, tmp_path, stderr)
    assert p.returncode == 1
    assert "cgr.dev/chainguard/nginx:nope" in p.stdout
    assert "score.yaml" in p.stdout
    assert "scanner is back" not in p.stdout


def test_a_database_problem_says_so(wf, tmp_path):
    p = image_run(wf, tmp_path, "FATAL init error: DB error: failed to download vulnerability DB")
    assert p.returncode == 1
    assert "vulnerability database" in p.stdout
    assert "score.yaml" not in p.stdout


def test_a_scanner_that_wont_install_says_so(wf, tmp_path):
    p = img.run(wf, tmp_path, installed="failure")[0]
    assert "couldn't be installed" in p.stdout
    assert "score.yaml" not in p.stdout


def test_trivys_own_error_is_shown(wf, tmp_path):
    p = image_run(wf, tmp_path, "something odd happened: XYZ-123")
    assert "XYZ-123" in p.stdout
