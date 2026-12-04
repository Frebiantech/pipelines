# pipelines

Shared pipeline steps for Frebiantech services and Dan's own projects. Each project calls them with a few lines, pinned to an exact commit, so a change is made once here and moved on deliberately.

This repo is **public** because GitHub only lets a private shared pipeline be used by repos with the same owner. So it holds **steps only, never secrets**.

## The security checks

Three checks at build time, each **off**, **warn** or **block**. Built so far: **leaked secrets** (gitleaks 8.30.1, default **block**) and **risky setup files** (Trivy 0.77.0, default **warn**). Vulnerable packages and images is next.

| Result | On block | On warn |
|---|---|---|
| Nothing found | goes on | goes on |
| Something found | **stops**, and says what and where | goes on, with a warning |
| The check couldn't run | **stops**: "couldn't check" never counts as passed | goes on, with a warning that it didn't run |

**Where it looks:** on a pull request, only that pull request's own changes, so a find points at what it adds and you hear about it before anything reaches main. On main (the release), the whole history (for secrets) or all files (for setup files), as the backstop. Call it from both.

The results are saved with each run (artifacts `security-results-leaked-secrets` and `security-results-setup-files`) so Backstage can show them.

### Calling it

Add a job to your pull-request pipeline and to your release pipeline, and make the release job wait for it:

```yaml
jobs:
  security-checks:
    uses: Frebiantech/pipelines/.github/workflows/security-checks.yml@<full-commit-SHA>
    with:
      leaked-secrets: block
      setup-files: warn

  release:
    needs: security-checks
    # ...
```

It works from any repo that can see this public one, including projects outside the Frebiantech organisation.

### The rules

- **Steps only, never secrets.** This repo stores none and asks callers for none.
- **If a later step needs a secret, pass it by name.** Never use `secrets: inherit`, which hands over every secret the caller has.
- **Pin an exact commit**, never a label like `@main` or `@v1`. Labels can be moved to other code. Move to a newer commit on purpose.
- **Any change here** needs a pull request with passing tests.

A false alarm? For leaked secrets, add the finding's fingerprint (shown in the gitleaks report) to a `.gitleaksignore` file in your repo. For risky setup files, add the rule ID (e.g. `DS-0002`) to a `.trivyignore` file in your repo.
