# pipelines

Shared, public GitHub Actions pipeline steps (reusable workflows) for Frebiantech services and Dan's personal projects. First user: the security checks (platform-lab spec `docs/specs/security-checks.md`, issue Frebiantech/platform-lab#54). Dan is a product manager, not a developer: keep updates short and plain.

## Rules for this repo

- **Public: steps only, never secrets.** No secrets stored here; callers pass each secret by name, never `secrets: inherit`.
- Every action used here is pinned to a full commit SHA; callers pin this repo to a full commit SHA too.
- Any change goes through a pull request with passing tests (enforced by a ruleset on `main`).

## Testing

`.venv/bin/pytest -v` from the repo root (set up with `python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt`). CI runs the same on every PR.

## How agents work here (Claude or Gemini — same rules)

- **Agree what's being built first:** before building anything the user would see or use, ask "spec first?" (bug fixes, wording or visual tweaks and "look at X" skip it; "just build it" overrides, and the skip is named in your update). How: `~/Developer/agent-rules/rules/spec-before-build.md`.
- **Work test-first:** a failing test first (confirm it fails for the right reason), then the smallest change to green, then the type check / lint / full test suite. Work on a branch or your own git worktree, never on `main`.
- **"Full test suite" means everything the project's CI runs**: unit, integration and browser (e2e) tests, plus the type check, lint and build. Take the list from `.github/workflows/` (or the project's `CLAUDE.md` if there's no CI), and run all of it before any merge, not just the quick unit tests.
- **One lead agent per session owns the work** — planning and coding, whatever the size. It can use its own subagents (reviewers, test-gap checks, research) and verifies what they report before acting. Splitting work between Claude and Gemini only happens from an agent-harness session.
- Pick models automatically. Never ask the user to switch models or chat windows.
- Never push to `main` or merge a PR without the user's explicit go-ahead.
- **Never read, print, search or edit `.env` files** (secrets) — not with file tools, shell commands, scripts or copies. `cp`/`ln` into a worktree is fine. Ask the user for any value or change.
