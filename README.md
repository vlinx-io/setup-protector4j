# Setup Protector4J CLI (`vlinx-io/setup-protector4j`)

Official GitHub Action to download, SHA-256 verify, cache, and run the **Protector4J 7 (P4JX)** CLI (`p4j`) on GitHub-hosted and self-hosted runners (`linux-x64`, `windows-x64`, `macos-arm64`, `macos-x64`).

Protector4J 7 protects Java 8–25 applications (Spring Boot, Tomcat WAR, Java SE, JavaFX, and commercial libraries) with a customized OpenJDK HotSpot runtime (`vlxjre`) and **64-bit in-memory Native-Hybrid protection** (zero temporary shared libraries written to disk).

## Security Model (Fail-Closed by Default)

- **Pinned Release Checksums:** Built-in SHA-256 digests are embedded for official releases (default `7.0.1`). Any download mismatch is deleted immediately and fails the job.
- **Fail-Closed for Custom Versions:** Requesting a version without a built-in checksum requires an explicit 64-character hex `sha256` input — this action never executes an unverified archive.
- **Zero-Secret Task Files:** Pass `P4JX_ACCOUNT_EMAIL` and `P4JX_ACCOUNT_PASSWORD` via GitHub Secrets environment variables. Never commit credentials into `p4j-task.yml`.
- **Zero Runtime npm Dependencies:** Implemented directly on Node 20 standard libraries (`node:https`, `node:crypto`, `node:fs`, `node:child_process`).

## Quick Start: Spring Boot 3 CI/CD Pipeline

```yaml
name: Build Protected Spring Boot Release

on:
  push:
    tags: ['v*']

jobs:
  protect:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '21'

      - name: Build Spring Boot Fat JAR
        run: mvn -B -DskipTests package

      - name: Setup Protector4J 7.0.1
        uses: vlinx-io/setup-protector4j@v1
        with:
          version: '7.0.1'

      - name: Cache Protector4J runtimes & cross-compiler
        uses: actions/cache@v4
        with:
          path: |
            ~/.local/share/protector4j
          key: p4j-runtime-${{ runner.os }}-jdk21-v7

      - name: Protect for linux-x64 and linux-aarch64
        env:
          P4JX_ACCOUNT_EMAIL: ${{ secrets.P4JX_ACCOUNT_EMAIL }}
          P4JX_ACCOUNT_PASSWORD: ${{ secrets.P4JX_ACCOUNT_PASSWORD }}
        run: |
          p4j --java-version 21 \
            --target-platform linux-x64,linux-aarch64 \
            springboot target/billing-service.jar dist \
            --protect-tier native-hybrid \
            --protect 'com.acme.billing.core.**' \
            --exclude 'com.acme.billing.dto.**,com.acme.billing.config.**' \
            --jvm-option -XX:MaxRAMPercentage=75.0
```

## Running a Checked-In `p4j-task.yml` Directly

You can export a credential-free `p4j-task.yml` from the Protector4J 7 GUI and run it directly in one step:

```yaml
- name: Protect with Protector4J task file
  uses: vlinx-io/setup-protector4j@v1
  env:
    P4JX_ACCOUNT_EMAIL: ${{ secrets.P4JX_ACCOUNT_EMAIL }}
    P4JX_ACCOUNT_PASSWORD: ${{ secrets.P4JX_ACCOUNT_PASSWORD }}
  with:
    version: '7.0.1'
    task-file: 'ci/p4j-task.yml'
    args: '--protect-tier native-hybrid'
```

## Inputs & Outputs

### Inputs

| Input | Default | Description |
|---|---|---|
| `version` | `7.0.1` | Three-segment Protector4J release version to install. |
| `sha256` | `""` | Expected 64-character hex SHA-256 digest. Built-in for `7.0.1`; required for non-pinned versions. |
| `download-region` | `com` | Official release mirror: `com` (`dl.protector4j.com`) or `cn` (`dl.protector4j.cn`). |
| `task-file` | `""` | Optional path to `p4j-task.yml`; executes `p4j --task-file <path>` after setup. |
| `args` | `""` | Optional extra CLI flags appended when `task-file` is set. |
| `working-directory` | `""` | Optional working directory for `task-file` execution. |

### Outputs

| Output | Description |
|---|---|
| `version` | Installed Protector4J version. |
| `cli-path` | Absolute path to the `p4j` executable. |
| `install-dir` | Directory added to `GITHUB_PATH`. |

## Self-Hosted & Air-Gapped Runners

- When `RUNNER_TOOL_CACHE` is set, the verified installation is cached under `${RUNNER_TOOL_CACHE}/protector4j/<version>/<platform>` with a `.complete` marker for zero-network reuse across jobs.
- For offline or air-gapped environments, pre-populate `P4JX_RUNTIME_CACHE_DIR` and `P4JX_COMPILER_CACHE_DIR` and set `P4JX_NO_COMPILER_DOWNLOAD=1`.

## Local Tests

```bash
npm test
```

## Learn More

- [CI/CD & Docker/Kubernetes Deployment Guide](https://protector4j.com/articles/cicd-and-docker-deployment/?utm_source=github&utm_medium=repo&utm_campaign=gh_action)
- [Protector4J 7 CLI Reference](https://protector4j.com/docs/cli-reference/?utm_source=github&utm_medium=repo&utm_campaign=gh_action)
- [Download Protector4J 7 (Free 7-Day Trial)](https://protector4j.com/download/?utm_source=github&utm_medium=repo&utm_campaign=gh_action)
