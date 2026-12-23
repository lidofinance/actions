# Common Actions and Workflows

This repo contains common actions and workflows for the Lido applications

## Workflows

- [`verify_commit_signatures.yml`](.github/actions/verify-commit-signatures/README.md)

### `prepare-release-draft.yml`

This workflow creates or updates a release draft for the current application version.
It should be triggered on a push to the `main` (or your variant) branch.

Example:

```yaml
name: Prepare release draft
on:
  push:
    branches:
      - main

permissions:
  contents: write

jobs:
  prepare-release-draft:
    uses: lidofinance/actions/.github/workflows/prepare-release-draft.yml@main
```

### `k8s-build-push-harbor.yml`

This reusable workflow validates application source, builds a Docker image, and
pushes it to the predefined Harbor registry for the selected target.

Security-sensitive validation and Harbor anti-rollback checks are implemented
in a standard-library-only Python helper. Its runtime and reusable action
revision are pinned, and its logic is covered by unit and workflow-contract
tests. The workflow YAML retains orchestration steps such as checkout, Docker
build, Trivy execution, registry login, and push.

It is intended to be called from application repositories through
`jobs.<job_id>.uses`. The caller selects the target, Harbor project, image name,
and Dockerfile. Registry addresses, GitHub Environment names, credential names,
source rules, and published image tags are controlled by the reusable workflow.

#### Inputs

| Name | Required | Description | Default |
|------|----------|-------------|---------|
| `target` | yes | One of `dev`, `staging`, `prod`, or `critical` | - |
| `tag` | for prod/critical | Published stable GitHub Release tag | `""` |
| `harbor_project` | yes | Team-owned Harbor project | - |
| `image` | yes | Image name inside the Harbor project; nested paths are supported | - |
| `dockerfile` | no | Dockerfile path relative to the repository root | `Dockerfile` |

`harbor_project` and `image` are separate values. For example,
`harbor_project: <harbor-project>` and `image: <image-name>` publish to
`<registry>/<harbor-project>/<image-name>:<tag>`.

`harbor_project` is the Harbor project assigned to the application team. It
normally follows the `team-<your_team_name>` naming convention.

#### Trusted target mapping

| Target | Registry | GitHub Environment | Image tag | Environment secret |
|--------|----------|--------------------|-----------|--------------------|
| `dev` | `registry.dev.k8s-dev.org` | `harbor_dev_release` | `dev` | `HARBOR_DEV_TOKEN` |
| `staging` | `registry.staging.k8s-staging.org` | `harbor_stage_release` | `staging` | `HARBOR_STAGE_TOKEN` |
| `prod` | `registry.prod.k8s-prod.org` | `harbor_prod_release` | release tag | `HARBOR_PROD_TOKEN` |
| `critical` | `registry.critical.k8s-prod.org` | `harbor_crit_release` | release tag | `HARBOR_CRIT_TOKEN` |

Each Environment must also provide `REGISTRY_USERNAME` as a GitHub Environment
variable. The caller grants the reusable workflow access to secrets with
`secrets: inherit`. The reusable workflow then selects the Environment and the
fixed token name for the requested target; the caller cannot choose either one.

#### Outputs

| Name | Description |
|------|-------------|
| `image_ref` | Published image reference, including its tag |

`image_ref` is returned only after a successful push. The `image_digest` output
and post-push manifest lookup have been removed.

#### Source selection and validation

For `prod` and `critical`:

- new callers may use `workflow_dispatch` from the protected `main` or `master`
  branch, even when the repository's default branch has another name;
- the legacy `workflow_run` scheme remains supported during migration: the
  caller must run from the protected default branch after a successful
  release-triggered `.github/workflows/run_on_release.yaml` in the same repository;
- the `tag` input must use stable SemVer form such as `v1.2.3` or `1.2.3`;
- the tag must belong to an existing published, non-draft, non-prerelease GitHub
  Release;
- the workflow checks out the tag, not the branch head;
- for `workflow_run`, the tagged commit must match the upstream `workflow_run.head_sha`;
- exactly one production source branch, `main` or `master`, must exist;
- the tagged commit must be contained in that production source branch;
- the tagged commit must not predate or diverge from any stable release already
  published to the target Harbor repository;
- the tag and GitHub Release are checked again before the build.

For legacy `workflow_run`, the execution branch is the repository's default
branch, which may have any valid name. For `workflow_dispatch`, the execution
branch must be `main` or `master`. In both modes, the image is built from the
release tag, not the execution branch's HEAD. Dispatch has no upstream run SHA;
the tag's resolved commit remains subject to all release and ancestry checks.
If both production branch names exist or neither exists, publication stops.

For rollback protection, the workflow reads stable SemVer tags from the target
Harbor repository after the image has been built and scanned, but before it is
pushed. Each existing Harbor tag must have a matching Git tag from the selected
production source branch, and its commit must be an ancestor of the candidate
commit. Missing or inconsistent history and Harbor authentication or API
failures stop publication. Changing a GitHub Release to prerelease therefore
cannot remove an already published image from the anti-rollback history.

For `dev` and `staging`, the workflow builds `github.sha` from the branch that
started the caller workflow. The `tag` input is forbidden. Access to the Harbor
credential is additionally limited by the deployment branch rules configured
on the corresponding GitHub Environment.

Before the Docker build, the workflow creates or replaces `build-info.json` in
the root of the isolated build context with the validated source information:

```json
{
  "version": "v1.2.3",
  "branch": "main",
  "commit": "0123456789abcdef0123456789abcdef01234567"
}
```

This preserves compatibility with applications that previously relied on the
legacy infrastructure workflow to populate this file before the build. Such
applications only need to copy `build-info.json` as part of their normal Docker
build context.

The same values are also passed as the `BUILD_VERSION`, `BUILD_BRANCH`, and
`BUILD_COMMIT` Docker build arguments. A Dockerfile that uses these arguments
must declare the corresponding `ARG` instructions. The workflow also adds the
standard OCI source, revision, and version labels.

#### Build and credential boundary

The caller cannot select the Docker build context. The workflow exports the
validated commit with `git archive` into an isolated temporary directory. This
context contains tracked repository files only and excludes `.git`, untracked
files, and the runner filesystem. The generated `build-info.json` is the only
file added or replaced in this context before the Docker build.

The selected Dockerfile must resolve to a regular file inside that isolated
context. Docker build runs before Harbor login, so an application-controlled
Dockerfile cannot copy the runner's Harbor Docker configuration into an image.
After a successful build, the workflow logs in to the target registry and pushes
the already-built local image.

For prod/critical, a blocking read-only Harbor preflight runs before the build
context is prepared. It uses the selected Harbor token only for API requests;
it does not log Docker in or save Harbor credentials in Docker configuration.
The same release checks run again after Harbor login, immediately before push.

Before building, it attempts a separate login to the fixed `dhi.io` registry
and to Docker Hub (`docker.io`) for Lido's paid DHI images, such as
`lidofinance/dhi-node`, used for subscription-backed security updates,
using the same secrets `DHI_USERNAME` and `DHI_TOKEN`. Use a read-only token
with pull access to both DHI and the required Lido DHI repositories on Docker Hub,
available to the publish job through repository/organization secrets or its
selected Environment. Repository and Environment secrets are managed through
Terraform code by the SecOps team; request credential changes through that
process rather than configuring secrets manually. Neither value is passed as a
Docker build argument or copied into the build context. BuildKit uses DHI
authentication to pull bases; Harbor credentials remain unavailable to the build.

Both logins are best-effort during rollout, so missing or invalid DHI credentials
do not prevent non-DHI builds. A DHI base that requires authentication can still
fail the actual Docker build when credentials are absent or invalid.

The isolated context does not include Git submodule contents. Applications that
need submodules in the Docker build require additional workflow support.

#### DHI base-image policy

Before building, the helper checks the selected Dockerfile from the isolated
build context. It checks for `dhi.io/` references, including all
`FROM` stages, external `COPY --from` sources, and `RUN --mount=from` sources.
References to previous local stages are allowed. Global `ARG` defaults and the
three workflow-supplied build arguments are resolved for `FROM` instructions.

Mandatory DHI enforcement is temporarily paused for every target. The check
runs before building with `continue-on-error: true`: non-DHI references and
unsupported syntax remain visible, but do not block publication. Policy
preparation and artifact upload are also best-effort during this period.
Allowing images without a DHI base is a temporary rollout exception, not a
permanent relaxation of the base-image policy.
This conservative static check currently rejects heredocs, non-default escape
characters, custom `# syntax=` frontends, advanced variable substitutions, and
variable image sources outside `FROM`. Use the standard Dockerfile frontend.
This is not a provenance guarantee: it does not verify image signatures, detect
arbitrary downloads in `RUN`, or certify registry mirrors as DHI images.

Known limitation / TODO before restoring mandatory DHI enforcement: BuildKit
also detects alternative frontend directives such as `// syntax=...`, which
this static parser does not currently validate. A custom frontend can interpret
the build definition differently from the checked `FROM` lines. Harden this
boundary separately; do not treat the advisory DHI check as proof of the base
image. See [BuildKit frontend detection](https://github.com/moby/buildkit/blob/v0.34.2/frontend/dockerfile/parser/directives.go#L117-L126).

Reviewed exceptions are downloaded from `lidofinance/vex-db`, branch `main`,
file `policy/dhi-exceptions.json`. This source is fixed in the helper's
`harbor_helper/dhi_policy.py`; the caller cannot select another repository or
branch. The helper resolves `main` once per publish job to a commit SHA and
downloads the file at that exact commit, not from a moving branch URL.

If the repository or file does not exist, access is denied, the network fails,
or the response/policy is malformed, the helper emits a warning and uses an
empty exception list. Invalid documents are rejected in full, never partially
applied. Non-DHI images receive no exceptions, but advisory validation does not
block publication during the rollout. This fallback applies only to the DHI
exception list, not to Trivy's VEX repositories or vulnerability database.

Each exception must specify the exact caller repository, image reference (no
wildcards), allowed targets, reason, and expiry date (inclusive). For example:

```json
{
  "exceptions": [
    {
      "repository": "example/application",
      "targets": ["staging", "prod"],
      "image": "docker.io/example/legacy-base@sha256:<full-digest>",
      "reason": "Temporary exception while migrating this application to DHI",
      "expires": "2026-12-31"
    }
  ]
}
```

Replace `<full-digest>` with the actual 64-character digest. Exceptions match
the resolved reference exactly as written in the Dockerfile; prefer digest-pinned
references. `scratch` also requires an explicit exception (or use a suitable DHI
static base). Expired exceptions are not accepted by the check. Approved exceptions
are logged, and policy counts appear in the job summary. The effective policy
and a `source.json` record (repository, branch, resolved SHA, download/fallback
status) are uploaded as an artifact for 30 days before DHI validation. The SHA
and status also appear in the job summary. Each publish job gets its own uniquely
named snapshot.

Updating exceptions in the protected policy branch does not require a helper
release or caller changes; new builds pick up the reviewed list. Configure
branch protection and mandatory SecOps approval in Terraform. Renaming the
policy repository or branch requires changing the central helper constants.
The download uses optional `VEX_DB_READ_TOKEN`, falling back to the job's
`GITHUB_TOKEN`. For a private policy repository, provision `VEX_DB_READ_TOKEN`
as a read-only GitHub App/PAT token with Contents access to that repository and
make the secret available to callers. Without that access, the empty-list
fallback still applies. A missing or corrupt local snapshot is reported as a
validation error, but the advisory step does not stop publication. Callers
cannot supply an exception file. DHI exceptions do not suppress Trivy findings.

#### Vulnerability scanning

The locally built image is scanned with Trivy before Harbor login and push. The
scan covers OS and application library vulnerabilities, including vulnerabilities
without an available fix. A JSON report containing all severity levels is stored
as a workflow artifact for 30 days, and severity counts are written to the job
summary.

The scanner pulls the image from a temporary local registry, without access to
the Docker socket. Only dedicated cache and report directories under
`RUNNER_TEMP/trivy` are mounted writable; the trusted VEX configuration is
mounted read-only. The image remains loaded in Docker for
publication without rebuilding. Both reusable workflow jobs use `ubuntu-24.04`.

Trivy uses its standard vulnerability database and applies VEX statements from
these enabled repositories, in descending priority:

1. Lido (`internal`): `https://github.com/lidofinance/vex`.
2. Docker Hardened Images (`dhi-vex`): `https://github.com/docker-hardened-images/advisories`.
3. Aqua VEX Hub (`default`): `https://github.com/aquasecurity/vexhub`.

The repository configuration is stored in the pinned helper action at
`.github/actions/k8s-harbor-helper/vex/repository.json`, independently of the
application checkout. Its runtime copy is mounted read-only into Trivy at
`/root/.trivy/vex/repository.yaml`, the path expected by Trivy. All enabled VEX
repositories are downloaded before scanning; a download failure makes the scan
unavailable, not clean.
JSON is a YAML subset, so Trivy accepts it at that path and the helper can generate
the runtime configuration with Python's standard library, without a YAML dependency.

In Trivy `v0.76.2`, precedence is package-level: the first repository with a
matching package index entry supplies its VEX document. A higher-priority
`affected` status therefore cannot be suppressed by a lower-priority
`not_affected` statement. Conversely, Lido `not_affected` can override a lower
source. A missing CVE statement in a selected Lido package document does not
fall through to DHI/default; the finding remains active. See the
[pinned resolver](https://github.com/aquasecurity/trivy/blob/v0.76.2/pkg/vex/repo.go).

##### Private Lido VEX access

Install a dedicated GitHub App on **only `lidofinance/vex`**, granting
**Contents: Read-only** (Metadata: Read-only is automatic). No write, Actions,
or Packages permissions, PAT, or OAuth client secret are required. SecOps manages
the configuration and secret provisioning through Terraform:

- Actions variable `VEX_APP_ID`: the App's Client ID (not secret).
- Actions secret `VEX_APP_PRIVATE_KEY`: the complete PEM private key, including
  its header, footer, and newlines; not a filesystem path.

The calling repository needs neither an App installation nor its own token with
access to VEX. However, reusable workflow jobs execute in the caller's context:
secrets stored only in the `actions` repository are not automatically available.
Make the variable and key available to approved callers, for example through a
restricted organization variable/secret, and pass the key by name or through
`secrets: inherit`. A selected caller Environment can also supply the key.
See [GitHub's reusable workflow secrets documentation](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows#passing-inputs-and-secrets-to-a-reusable-workflow).
This does not isolate the App key to the reusable workflow: another authorized
workflow in a caller repository could also use the secret to mint a token.
Use a dedicated read-only App and restrict which repositories receive its key.
Keeping the key inaccessible to callers would require a separate credential
broker or another centrally controlled execution mechanism.

The publish job creates an installation token immediately before VEX preparation
using SHA-pinned `actions/create-github-app-token`. The request explicitly limits
access to `owner: lidofinance`, `repositories: vex`, and `permission-contents: read`.
The token expires after one hour; the action also revokes it in its job post-step.
Create and consume it in the same job. See the
[action documentation](https://github.com/actions/create-github-app-token).

`prepare-trivy` copies the trusted configuration into a unique mode-0600 file
under `RUNNER_TEMP`, outside the build context, cache, and reports. It injects the
installation token into the native `token` field of **only the Lido entry**.
Both Trivy containers mount this file read-only; the cleanup step removes it
after scanning, including on failure. Do not log or upload this credential file.
The PEM key is never mounted into Trivy. No token value is passed in Docker
arguments or the global `GITHUB_TOKEN` environment variable; DHI/default entries
remain unauthenticated. See the
[pinned downloader](https://github.com/aquasecurity/trivy/blob/v0.76.2/pkg/downloader/download.go).

The VEX publisher must use a GitHub API archive URL in `vex-repository.json`:

```json
"locations": [
  {"url": "https://api.github.com/repos/lidofinance/vex/tarball/main//*?archive=tar.gz"}
]
```

Our private-repository tests returned 404 for the regular `github.com/.../archive/`
URL even with valid credentials. The API URL worked with both a read-only PAT
and an App installation token. `//*` selects the archive's root directory;
`archive=tar.gz` specifies its format. Trivy's native repository `token` field
authenticates both the manifest and API archive requests. It also applies to
bundle locations, so only trusted download endpoints may be published in the
manifest. The automatic caller `github.token` is not used as a fallback.

Missing/invalid App credentials or a VEX download failure make scanning unavailable:
dev remains report-only; staging/prod/critical fail closed. The key is optional
in the workflow-call schema only to preserve that dev behavior, not to allow
anonymous fallback for the private source.

The DHI exception policy remains at `lidofinance/vex-db` and continues using
`VEX_DB_READ_TOKEN`. It is independent of the VEX repository and the App credentials.

##### Rollout hold: Lido repository not ready

This change enables the Lido entry in preparation for rollout. Do not merge or
deploy it while `lidofinance/vex` is empty or lacks a valid `vex-repository.json`,
supported `0.1` index, and referenced VEX documents. An empty/private inaccessible
source fails the download and blocks staging/prod/critical; dev remains report-only.
There is intentionally no silent fallback that drops the highest-priority source.

Once the repository is ready, verify private manifest/bundle downloads, conflict
precedence in both directions (`affected` vs `not_affected`), partial package/CVE
coverage, and the unchanged dev/non-dev publication policy. Update the helper
commit pin whenever the helper changes. Local Trivy `v0.76.2` smoke tests against
a private test repository verified fresh anonymous/invalid-token rejection,
App-token downloads of the manifest/archive/index/synthetic VEX, and token
revocation (HTTP 401 afterwards). This is not validation of `lidofinance/vex`,
the GitHub Actions integration, CVE suppression, precedence, or Harbor behavior.

##### Publication policy

Findings remaining after VEX filtering are handled as follows:

| Target | CRITICAL findings | HIGH and lower findings |
| --- | --- | --- |
| `dev` | Warning; publication continues | Warning; publication continues |
| `staging`, `prod`, `critical` | Publication blocked | Warning; publication continues |

Findings without an available fix are also reported. The JSON report is uploaded
before summarizing. VEX-suppressed findings are retained separately through
`--show-suppressed` and excluded from the active severity counts.

Preparation and scanning use `continue-on-error` only for `dev`. The summary
step enforces the policy; it no longer ignores errors. In dev, a failed/skipped
scan or invalid/missing report is shown as **unavailable**, without inventing
zero findings, and publication continues. In other targets, preparation,
scanning, or report-validation errors block publication. Artifact upload
remains advisory because the policy uses the local report, not the artifact.
There is no empty-VEX fallback presented as a valid scan.
The workflow sets `TRIVY_REPORT_ONLY=true` only for dev. The CI scan does not
apply Harbor CVE allowlists. The official Trivy `v0.76.2` container is pinned by
digest; the Harbor scanner is not upgraded by this change.

Harbor policy is unchanged: CRITICAL vulnerabilities block image pulls in
staging, production, and critical; dev scans images without this pull block.
This is a pull-time control, not a CI push gate: a successful CI push does not
mean a vulnerable image can be deployed. HIGH findings do not imply the same
Harbor block under this CRITICAL-only policy.

Source validation, build failures, Harbor login, anti-rollback, and push remain
fatal.

#### Dependency scanning (Socket)

Before the image is built, the `socket` job scans the dependency manifests of
the validated commit (`socketdev-release-scan.yml`) and shows the result in the
job summary. A Block finding of the Socket policy, or a failed scan, stops the
release.

The scan becomes the head scan of the repository in Socket only when the commit
is released from `main` or `master`, whichever exists; without them from
`develop`; otherwise from the repository's default branch.

#### Release preflight and partial-failure recovery

Prod/critical preflight rejects an already-published target tag before spending
time building and scanning. It also validates existing stable SemVer Harbor
tags against Git history. The final check repeats both validations before push
to detect changes after preflight; there is no automatic reuse or overwrite of
an existing stable release image.

Before rollout, audit the existing Harbor release history. Every retained
stable SemVer tag must have a matching Git tag whose commit belongs to the
selected production source branch. Restore missing Git tags only from verified
release records. If history cannot be verified, coordinate a migration decision
with SecOps; the workflow does not silently ignore legacy tags.

Publication completes after a successful push and returns `image_ref`, without
a post-push digest lookup. Before rerunning a release that may already have
been published, inspect the existing image and original push logs: stable tags
remain immutable, and preflight rejects a blind rebuild under the same tag.

#### Required repository and Harbor configuration

- Have SecOps provision the GitHub Environments and variables/secrets listed in
  the target mapping table through Terraform. This includes all Harbor registry
  secrets (`HARBOR_DEV_TOKEN`, `HARBOR_STAGE_TOKEN`, `HARBOR_PROD_TOKEN`, and
  `HARBOR_CRIT_TOKEN`) and the `REGISTRY_USERNAME` Environment variable.
  Repository and Environment secrets, including DHI credentials, follow the
  same managed process; do not provision registry credentials manually.
- Configure each Environment's deployment branch rules. Required reviewers are
  optional; the workflow itself does not require a manual approval.
- For `harbor_prod_release` and `harbor_crit_release`, allow the protected
  production branch (`main` or `master`). During migration, also allow the
  protected default branch for legacy `workflow_run` callers if it differs.
- Protect both reserved production branch names, `main` and `master`, against
  unauthorized creation, deletion, and force-push. Keep exactly one of them in
  each application repository.
- Enable Harbor tag immutability for production and critical repositories. The
  workflow does not use `docker manifest inspect` as an overwrite protection.
- Keep immutable production and critical images in Harbor. Their stable SemVer
  tags are the authoritative anti-rollback history used by the workflow.
- Protect release tags in GitHub against update and deletion. Restrict creation
  of release tag patterns to trusted maintainers or release automation.
- Scope each Harbor robot credential to the intended team project and target,
  with pull and push access to its repositories.

### Usage examples

#### Production or critical release image

New callers can use a `workflow_dispatch` workflow with a required string `tag`
input, passing it to this reusable workflow with `target: prod` or `critical`.
Release automation can invoke it with
`gh workflow run <workflow.yml> --ref main -f tag=<release-tag>` (use `master`
for repositories with that production branch). The dispatch workflow must also
exist on the default branch. Manual dispatch is supported too, but the tag must
still identify an existing published stable GitHub Release.

The following legacy example remains supported during migration. Its first
workflow runs for a published GitHub Release and stores the tag as a short-lived
artifact without access to Harbor credentials.

```yaml
name: Run_on_release

on:
  release:
    types:
      - published

permissions:
  contents: read

jobs:
  save-release-tag:
    runs-on: ubuntu-22.04
    steps:
      - name: Validate and save stable release tag
        shell: bash
        env:
          RELEASE_DRAFT: ${{ github.event.release.draft }}
          RELEASE_PRERELEASE: ${{ github.event.release.prerelease }}
          RELEASE_TAG: ${{ github.event.release.tag_name }}
        run: |
          set -euo pipefail

          if [[ "$RELEASE_DRAFT" != "false" || "$RELEASE_PRERELEASE" != "false" ]]; then
            echo "::error::Only published stable releases can start a production build"
            exit 1
          fi

          if [[ ! "$RELEASE_TAG" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            echo "::error::Release tag must use stable SemVer such as v1.2.3 or 1.2.3"
            exit 1
          fi

          printf '%s\n' "$RELEASE_TAG" > release_tag.txt

      - name: Upload release tag
        uses: actions/upload-artifact@<full-commit-sha>
        with:
          name: production-release-tag
          path: release_tag.txt
          if-no-files-found: error
          retention-days: 1
```

The second workflow starts from the protected default branch after the first
workflow succeeds. It downloads and validates the exact artifact from the
triggering run, then passes the tag to the reusable workflow.

```yaml
name: triggered_release

on:
  workflow_run:
    workflows:
      - Run_on_release
    types:
      - completed

permissions: {}

jobs:
  release-tag:
    if: ${{ github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'release' }}
    runs-on: ubuntu-22.04
    permissions:
      actions: read
    outputs:
      tag: ${{ steps.release.outputs.tag }}
    steps:
      - name: Download release tag
        uses: actions/download-artifact@<full-commit-sha>
        with:
          name: production-release-tag
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ secrets.GITHUB_TOKEN }}
          path: ${{ runner.temp }}/release-artifact

      - name: Validate release tag
        id: release
        shell: bash
        env:
          TAG_FILE: ${{ runner.temp }}/release-artifact/release_tag.txt
        run: |
          set -euo pipefail

          if [[ ! -f "$TAG_FILE" || -L "$TAG_FILE" ]]; then
            echo "::error::Release tag artifact is not a regular file"
            exit 1
          fi

          mapfile -t lines < "$TAG_FILE"
          if [[ "${#lines[@]}" -ne 1 || ! "${lines[0]}" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            echo "::error::Release tag artifact must contain exactly one stable SemVer tag"
            exit 1
          fi

          echo "tag=${lines[0]}" >> "$GITHUB_OUTPUT"

  build:
    needs: release-tag
    permissions:
      contents: read
    uses: lidofinance/actions/.github/workflows/k8s-build-push-harbor.yml@main
    with:
      target: prod
      tag: ${{ needs.release-tag.outputs.tag }}
      harbor_project: <harbor-project>
      image: <image-name>
      # dockerfile: path/to/Dockerfile
    secrets: inherit
```

For the critical registry, use the same caller with `target: critical`.

#### Development image

This example publishes the mutable `dev` tag from `develop`. The
`harbor_dev_release` Environment must allow the same branch.

```yaml
name: Build development image

run-name: Build development image from ${{ github.ref_name }}

on:
  workflow_dispatch:
  push:
    branches:
      - develop
    paths-ignore:
      - ".github/**"
      - "test/**"

permissions:
  contents: read

jobs:
  build:
    uses: lidofinance/actions/.github/workflows/k8s-build-push-harbor.yml@main
    with:
      target: dev
      harbor_project: <harbor-project>
      image: <image-name>
      # dockerfile: path/to/Dockerfile
    secrets: inherit
```

#### Staging image

Staging uses the same branch-based flow. This example publishes the mutable
`staging` tag from `main`.

```yaml
name: Build staging image

run-name: Build staging image from ${{ github.ref_name }}

on:
  workflow_dispatch:
  push:
    branches:
      - main
    paths-ignore:
      - ".github/**"
      - "test/**"

permissions:
  contents: read

jobs:
  build:
    uses: lidofinance/actions/.github/workflows/k8s-build-push-harbor.yml@main
    with:
      target: staging
      harbor_project: <harbor-project>
      image: <image-name>
      # dockerfile: path/to/Dockerfile
    secrets: inherit
```

### Notes

Development and staging use mutable `dev` and `staging` image tags. Production
and critical use the supplied immutable release tag.

The current build loads a single-platform image into the local Docker daemon
before publishing. Multi-platform builds require a different publish design.

The Harbor caller templates temporarily use this reusable workflow at `@main`
during rollout. This is not the permanent pinning policy: after stabilization,
replace it with a reviewed full commit SHA retained in the target branch.
Deploy those callers only after the updated workflow is merged into
`actions/main`. Changes to that protected branch must be reviewed; during this
period callers trust its changing contents. Internal helper actions and
third-party actions remain pinned to full commit SHAs.

`secrets: inherit` grants the called workflow access to secrets available to the
caller. Use it only with the trusted reusable workflow from protected
`lidofinance/actions/main`. The workflow references only the fixed Harbor token
name selected for the requested target and never passes that token to the
Docker build.

### `k8s-preview.yml`

This reusable workflow deploys a temporary preview stand for a pull request, or
deletes one. A developer starts it by hand from the application repository.

For `action: deploy` it:

1. Checks the inputs and finds the head commit of the pull request. The pull
   request must be open and come from a branch of the same repository; forks
   are rejected.
2. Builds the image from that commit and pushes it to the Harbor registry for
   the selected target, tagged `pr-<number>`.
3. Writes a preview descriptor to the team charts repository, on the `preview`
   branch, at `previews/<target>/<app>-pr-<number>.yaml`. Argo CD picks the
   descriptor up and deploys the chart with the image pinned to its digest.
4. Comments on the pull request with the preview URL:
   `https://<app>-<number>.<target>.branch-preview.org/`.

For `action: delete` it removes the descriptor, and Argo CD removes the stand.
Descriptors that have not been updated for 72 hours are removed by
[`k8s-preview-cleanup.yml`](#k8s-preview-cleanupyml).

#### Inputs

| Name | Required | Description | Default |
|------|----------|-------------|---------|
| `action` | no | `deploy` or `delete` | `deploy` |
| `pr_number` | yes | Pull request number in the application repository | - |
| `target` | yes | `dev` or `staging` | - |
| `app` | yes | App name, used in the descriptor, resource names and the preview URL | - |
| `harbor_project` | yes | Team-owned Harbor project | - |
| `image` | no | Image name inside the Harbor project | `app` |
| `dockerfile` | no | Dockerfile path relative to the repository root | `Dockerfile` |
| `charts_repository` | yes | `owner/repo` of the team charts repository that Argo CD reads | - |
| `charts_revision` | no | Revision of `charts_repository` that contains the Helm chart | `main` |
| `chart_path` | no | Chart path inside `charts_repository` | `app` |
| `name_parameter` | no | Helm value that sets the resource name of the main component | `overrides.name` |
| `additional_name_aliases` | no | JSON list of other dependency aliases that also need unique resource names | `[]` |
| `ingress_component` | no | Dependency alias to expose when more than one component defines an ingress | `""` |

The caller passes `HARBOR_DEV_TOKEN`, `HARBOR_STAGE_TOKEN` and
`K8S_HELM_UPDATER_APP_PRIVATE_KEY` by name, as in the example below. The
values come from the `preview` environment (see
[Required configuration](#required-configuration)): a caller job cannot read
Environment secrets, so it usually passes empty values, and the environment
secret of the same name replaces them in the workflow. The workflow only sees
the secrets it declares.

`name_parameter` must point at the `name` value of the chart's dependency
alias. Charts built from `k8s-helm-charts-template` with the `overrides` alias
can keep the default. A chart that uses its own alias, for example
`my-app`, sets `name_parameter: my-app.name`.

The registry is chosen by `target`, the same way as in `k8s-build-push-harbor.yml`.
The caller cannot change it.

| Target | Registry | Secret |
|--------|----------|--------|
| `dev` | `registry.dev.k8s-dev.org` | `HARBOR_DEV_TOKEN` |
| `staging` | `registry.staging.k8s-staging.org` | `HARBOR_STAGE_TOKEN` |

#### Outputs

| Name | Description |
|------|-------------|
| `image_ref` | Published image, pinned to its registry digest |
| `descriptor` | Preview descriptor written to the charts repository |

#### Required configuration

In the **application repository**, create a GitHub Environment named
`preview` with:

| Kind | Name | Purpose |
|------|------|---------|
| Variable | `REGISTRY_USERNAME` | Harbor robot account name |
| Secret | `HARBOR_DEV_TOKEN` | Harbor robot token for `dev` |
| Secret | `HARBOR_STAGE_TOKEN` | Harbor robot token for `staging` |
| Variable | `K8S_HELM_UPDATER_APP_CLIENT_ID` | Client ID of the team's GitHub App that writes to the charts repository |
| Secret | `K8S_HELM_UPDATER_APP_PRIVATE_KEY` | Private key of that GitHub App |

Each team has its own GitHub App. The names are the same for every team;
each repository's `preview` environment holds its own team's App. The caller
does not pass them.

**Request the GitHub App through your DevOps Liaisons.** DevOps/SecOps creates the team's App, gives it `Contents: write`, installs
it on the team's charts repository and shares its client ID and private key
with the team lead. The team lead then adds them to the `preview`
environments above.

In the **charts repository**:

- Create a `preview` branch with `previews/dev/` and `previews/staging/`
  folders. Argo CD watches this branch; the name is fixed.
- The team's GitHub App must be installed here with `Contents: write`. DevOps
  does this when the App is requested through the DevOps Liaisons.
- Protect the `preview` branch so that only the GitHub App can update it.
- Add the cleanup workflow described below.

#### Usage example

Add this workflow to the application repository, for example as
`.github/workflows/preview.yaml`. Run it from the **Actions** tab and enter the
pull request number.

```yaml
name: Preview stands management
run-name: >-
  ${{ format('{0} preview for PR #{1} ({2})', inputs.action, inputs.pr_number, inputs.preview_env) }}

on:
  workflow_dispatch:
    inputs:
      action:
        description: Preview operation
        default: deploy
        type: choice
        options: [deploy, delete]
      pr_number:
        description: Pull request number
        required: true
        type: string
      preview_env:
        description: Preview environment
        required: true
        type: choice
        options: [dev, staging]

permissions: {}

jobs:
  preview:
    permissions:
      contents: read
      pull-requests: write
    uses: lidofinance/actions/.github/workflows/k8s-preview.yml@main
    # The values come from the preview environment; see Required configuration.
    secrets:
      HARBOR_DEV_TOKEN: ${{ secrets.HARBOR_DEV_TOKEN }}
      HARBOR_STAGE_TOKEN: ${{ secrets.HARBOR_STAGE_TOKEN }}
      K8S_HELM_UPDATER_APP_PRIVATE_KEY: ${{ secrets.K8S_HELM_UPDATER_APP_PRIVATE_KEY }}
    with:
      action: ${{ inputs.action }}
      pr_number: ${{ inputs.pr_number }}
      target: ${{ inputs.preview_env }}
      app: <app-name>
      harbor_project: <harbor-project>
      charts_repository: lidofinance/<helm-charts-team>
```

If the chart has more than one component, give each component a unique name
and choose the one that gets the ingress:

```yaml
    with:
      # ...same inputs as above...
      name_parameter: my-app.name
      additional_name_aliases: '["my-app-worker"]'
      ingress_component: my-app
```

To test a chart change that is not merged yet, point `charts_revision` at its
branch:

```yaml
      charts_revision: my-chart-change
```

### `k8s-preview-cleanup.yml`

This reusable workflow runs in the **charts repository**. It deletes preview
descriptors on the `preview` branch whose `updated` time is more than 72
hours old, in one commit made by the GitHub App. Argo CD then removes those
stands. Deploying a preview again resets its 72 hours.

It only changes the `preview` branch, whichever branch the caller runs on. If
another preview is written while the cleanup runs, it scans again instead of
overwriting that change.

#### Required configuration

The workflow has no inputs. The caller passes `K8S_HELM_UPDATER_APP_PRIVATE_KEY`
by name, as for `k8s-preview.yml`. In the
charts repository, create a GitHub Environment named `preview` with the
`K8S_HELM_UPDATER_APP_CLIENT_ID` variable and the
`K8S_HELM_UPDATER_APP_PRIVATE_KEY` secret. Use the same team GitHub
App as for `k8s-preview.yml`, requested through the DevOps Liaisons. The
workflow only cleans up the repository it runs in.

#### Usage example

```yaml
name: Clean up expired previews

on:
  schedule:
    - cron: '0 1 * * *'
  workflow_dispatch:

permissions:
  contents: read

concurrency: cleanup-previews

jobs:
  cleanup:
    uses: lidofinance/actions/.github/workflows/k8s-preview-cleanup.yml@main
    # The value comes from the preview environment.
    secrets:
      K8S_HELM_UPDATER_APP_PRIVATE_KEY: ${{ secrets.K8S_HELM_UPDATER_APP_PRIVATE_KEY }}
```

## Actions

### `validate-inputs`

Validates GitHub workflow inputs against a basic character allowlist.

This action can reject common shell metacharacters in user-controlled inputs. It
does not validate the grammar or authorization rules of a particular field and
must not be treated as sufficient validation for Docker tags, image names,
registry addresses, filesystem paths, or other security-sensitive values.

The action expects workflow inputs serialized as JSON.

Example:

```yaml
- name: Validate inputs
  uses: lidofinance/actions/.github/actions/validate-inputs@<full-commit-sha>
  with:
    inputs: ${{ toJSON(inputs) }}
```

For pull request testing, use the feature branch instead of `main` until the action is merged:

```yaml
- name: Validate inputs
  uses: lidofinance/actions/.github/actions/validate-inputs@<full-commit-sha>
  with:
    inputs: ${{ toJSON(inputs) }}
```

#### Example in a reusable workflow

```yaml
name: Example reusable workflow

on:
  workflow_call:
    inputs:
      tag:
        required: true
        type: string
      image:
        required: true
        type: string

jobs:
  example:
    runs-on: ubuntu-22.04
    steps:
      - name: Validate inputs
        uses: lidofinance/actions/.github/actions/validate-inputs@<full-commit-sha>
        with:
          inputs: ${{ toJSON(inputs) }}
```

#### Allowed characters

The current validation pattern is:

```text
^[\d\w.,\-/]+$
```

Allowed characters include letters, numbers, underscore, dot, comma, dash and slash.

Inputs containing shell metacharacters such as quotes, semicolons, dollar signs, spaces, or command substitutions will be rejected.

Comma is intentionally accepted by this generic action, but several GitHub
Actions parse comma-containing inputs as lists. Callers must add field-specific
validation that rejects comma whenever a value must represent exactly one tag,
image, path, or destination. The Harbor reusable workflow implements its own
field-specific validation and does not use this generic action.

For other workflows and actions, prefer full commit SHAs for reproducibility.
The documented exception is the centrally managed Harbor reusable workflow at
`lidofinance/actions/.github/workflows/k8s-build-push-harbor.yml@main`.
