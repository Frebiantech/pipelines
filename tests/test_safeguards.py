"""The public repo's safeguards (spec change notes, 4 Dec): steps only, never secrets;
secrets passed by name, never 'inherit all'; everything pinned to an exact commit."""
import re

from conftest import ROOT, load

SHA = re.compile(r"@[0-9a-f]{40}$")
USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", re.M)


def all_workflows():
    return sorted((ROOT / ".github/workflows").glob("*.y*ml"))


def test_security_checks_is_a_shared_pipeline_only(workflow):
    assert list(workflow["on"]) == ["workflow_call"], "callable by other repos, nothing else"


def test_asks_callers_for_no_secrets(workflow):
    assert "secrets" not in (workflow["on"]["workflow_call"] or {})


def test_no_workflow_reads_secrets():
    for wf in all_workflows():
        assert not re.search(r"(?<![\w-])secrets\s*[.:]", wf.read_text()), f"{wf.name} touches secrets"


def test_only_reads_the_code(workflow):
    assert workflow["permissions"] == {"contents": "read"}
    for job in workflow["jobs"].values():
        assert job.get("permissions", {"contents": "read"}) == {"contents": "read"}


def test_every_action_pinned_to_a_commit():
    refs = [(wf.name, u) for wf in all_workflows() for u in USES.findall(wf.read_text())
            if not u.startswith("./")]
    assert refs
    for name, ref in refs:
        assert SHA.search(ref), f"{name}: {ref} must be pinned to a full commit SHA"


def test_scanner_download_is_pinned_and_checksum_checked(workflow):
    text = (ROOT / ".github/workflows/security-checks.yml").read_text()
    assert "gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz" in text
    assert "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" in text
    assert "sha256sum -c" in text


def test_readme_example_pins_a_commit_and_never_inherits_secrets():
    readme = (ROOT / "README.md").read_text()
    calls = re.findall(r"uses:\s*(Frebiantech/pipelines/\S+)", readme)
    assert calls, "README shows how to call it"
    # Never a label: either a real commit or a placeholder that says to put one.
    assert all(SHA.search(c) or c.endswith("@<full-commit-SHA>") for c in calls), calls
    assert not re.search(r"^\s*secrets:\s*inherit", readme, re.M), "the example never inherits all secrets"
