# pipelines

Shared pipeline steps for Frebiantech services and Dan's own projects. Each project calls them with a few lines, pinned to an exact commit, so a change is made once here and moved on deliberately.

This repo is **public** because GitHub only lets a private shared pipeline be used by repos with the same owner. So it holds **steps only, never secrets**.

## The security checks

Three checks at build time, each **off**, **warn** or **block**. Built so far: **leaked secrets** (gitleaks 8.30.1, default **block**), **risky setup files** (Trivy 0.77.0, default **warn**) and **vulnerable packages** (Trivy 0.77.0, default **block** — stops on HIGH or CRITICAL findings with a fix available; warns on everything else, ignoring LOW noise). Container images is next.

| Result | On block | On warn |
|---|---|---|
| Nothing found | goes on | goes on |
| Something found | **stops**, and says what and where *(for vulnerable packages, only HIGH/CRITICAL with a fix stop; unfixed or MEDIUM finds warn)* | goes on, with a warning |
| The check couldn't run | **stops**: "couldn't check" never counts as passed | goes on, with a warning that it didn't run |

**Where it looks:** on a pull request, only that pull request's own changes (changed commits for secrets, changed files for setup files, changed dependency lists for vulnerable packages — passing straight away if none changed), so a find points at what it adds and you hear about it before anything reaches main. On main (the release), the whole history (for secrets) or all files (for setup files and vulnerable packages), as the backstop. Call it from both.

**Vulnerability database:** Trivy downloads its free vulnerability database at scan time from GitHub Container Registry (`ghcr.io/aquasecurity/trivy-db:2`, with `public.ecr.aws/aquasecurity/trivy-db:2` as fallback — no account needed). If that download fails, the check reports "didn't run" (never "passed").

The results are saved with each run (artifacts `security-results-leaked-secrets`, `security-results-setup-files` and `security-results-vulnerable-packages`) so Backstage can show them.

### Calling it

Add a job to your pull-request pipeline and to your release pipeline, and make the release job wait for it:

```yaml
jobs:
  security-checks:
    uses: Frebiantech/pipelines/.github/workflows/security-checks.yml@<full-commit-SHA>
    with:
      leaked-secrets: block
      setup-files: warn
      vulnerable-packages: block

  release:
    needs: security-checks
    # ...
```

It works from any repo that can see this public one, including projects outside the Frebiantech organisation.

### The image check

`image-check.yml` checks a service's container image for packages with known vulnerabilities (Trivy 0.77.0). It runs after the image is built and before it reaches dev, and it shares the **vulnerable packages and images** setting (default **block**).

| Find | On block | On warn |
|---|---|---|
| Serious (HIGH or CRITICAL) **and a fix exists** | **stops** | goes on, with a warning |
| Serious with no fix yet, or MEDIUM | goes on, with a warning | goes on, with a warning |
| The check couldn't run (scanner, its database, or the image missing) | **stops** | goes on, with a warning |

LOW finds aren't reported.

**What it says:** when the image check can't run, it says why: the scanner wouldn't install, the image named in score.yaml can't be found (check its name and tag), or the vulnerability database couldn't be downloaded. On a pull request, every check talks about the pull request's check, not a release. The vulnerability database is downloaded fresh on every run from Trivy's public store (no account needed); if it can't be fetched, the check didn't run.

An image built from the service's own code is passed in as an artifact of the same run (`docker save` to `image.tar`), so this pipeline never signs in to an image store and gets no tokens. A named image the service doesn't build (say, `nginx:1.30-alpine`) is checked straight from its public store.

```yaml
jobs:
  build:
    # ... build the image, then: docker save "$IMAGE" -o image.tar, and upload it as the artifact "image"

  image-check:
    needs: build
    uses: Frebiantech/pipelines/.github/workflows/image-check.yml@<full-commit-SHA>
    with:
      vulnerable-packages: block
      image-artifact: image           # or  image: nginx:1.30-alpine
      platform: linux/arm64           # for a named image: the chip type you run on

  release:
    needs: [security-checks, image-check]
```

The usual fix for an Alpine-based image is one line in its Dockerfile, `RUN apk upgrade --no-cache`: on the lab's real images it cleared every serious find. Results are kept as the artifact `security-results-vulnerable-image`.

### The rules

- **Steps only, never secrets.** This repo stores none and asks callers for none.
- **If a later step needs a secret, pass it by name.** Never use `secrets: inherit`, which hands over every secret the caller has.
- **Pin an exact commit**, never a label like `@main` or `@v1`. Labels can be moved to other code. Move to a newer commit on purpose.
- **Any change here** needs a pull request with passing tests.

A false alarm? For leaked secrets, add the finding's fingerprint (shown in the gitleaks report) to a `.gitleaksignore` file in your repo. For risky setup files or vulnerable packages, add the rule or vulnerability ID (e.g. `DS-0002` or `CVE-2021-23337`) to a `.trivyignore` file in your repo.
