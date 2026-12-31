# ZeroGuard & NetGuard-XDP Capstone
**Runtime Auditing & Automated SOAR Platform for Secure Mesh VPN Overlays**

---

## 1. Detailed Project Overview

**ZeroGuard & NetGuard-XDP** is a defensive systems-security capstone project combining Linux kernel-level packet/syscall enforcement with modular Go control-plane and auditing utilities. Designed for mesh VPN overlays, the architecture pairs fast data-plane primitives (**NetGuard-XDP** at the NIC driver layer and **SyscallShield** via BPF LSM hooks) with user-space verification and forensic tooling:

- **Tamper-evident forensic logging** via a SHA-256 hash-chained audit ledger (`internal/auditledger`).
- **Exfiltration heuristics** via Shannon entropy inspection (`internal/entropy`).
- **Zero-trust access gating** via mTLS certificate, posture, and risk checks (`internal/ztna`).
- **Compliance evidence export** mapped to controls such as NIST SP 800-53 and SOC 2 (`internal/compliance`).
- **Automated verification & artifact checks** via `Makefile` and GitHub Actions CI (`.github/workflows/ci.yml`).

> **Scope & Portability Note:** The C eBPF sources (`bpf/*.c`) represent kernel-space enforcement stubs intended for Linux `clang -target bpf` toolchains (WSL2/Linux/CI), while the Go packages and CLIs are structured so unit tests (`go test ./...`) and builds (`go build ./...`) run cleanly across platforms from a single module root.

---

## 2. The 5 Ws and How

| Dimension | Details |
| :--- | :--- |
| **Who** | Built by **Karthik Shankar Prasad** (`CyberProjects341`) as a cybersecurity capstone project associated with **Sheridan College** (Honours Bachelor of Information Sciences – Cybersecurity). |
| **What** | A runtime auditing and automated SOAR/defensive tooling suite covering XDP packet drops (`XDP_DROP`), LSM syscall denials (`-EPERM`), an immutable SHA-256 audit ledger, Shannon entropy payload inspection, ZTNA authorization decisions, and compliance reporting. |
| **When** | Initiated **November 2026** and iterated through **December 2026** (with ongoing CI/CD and documentation refinement). |
| **Where** | Developed locally on Windows 11 (`C:\Projects\ZeroGuard & NetGuard-XDP\zeroguard-mesh-security`) with Linux/WSL2/GitHub Actions targets for eBPF compilation, hosted at `CyberProjects341/ZeroGuard-NetGuard-XDP-runtime-auditing-and-SOAR-tooling`. |
| **Why** | Perimeter firewalls and post-hoc log collection are too slow for volumetric DDoS, container escapes, and silent exfiltration inside overlay networks; pairing kernel-level drops with verifiable audit trails supports incident response and compliance audits. |
| **How** | Organizes Go code under a single `go.mod` module (`internal/` for testable logic + `*_test.go`, `cmd/` for CLI entrypoints), isolates C eBPF stubs in `bpf/`, automates builds/tests with `Makefile`, and enforces `go vet`, `go test`, `go build`, and artifact signing checks in CI. |

---

## 3. Repository Structure

```text
ZeroGuard-NetGuard-XDP-runtime-auditing-and-SOAR-tooling/
├── .github/
│   └── workflows/
│       └── ci.yml                        # Go vet, tests, builds, eBPF compile & verification CI
├── bpf/
│   ├── netguard_xdp.c                    # XDP NIC-level packet filter stub (XDP_DROP)
│   └── syscall_shield.lsm.c              # BPF LSM mandatory access control stub (-EPERM)
├── cmd/
│   ├── audit-ledger/
│   │   └── main.go                       # CLI runner for hash-chained audit ledger
│   ├── compliance-auditor/
│   │   └── main.go                       # CLI runner for compliance attestation export
│   ├── entropy-analyzer/
│   │   └── main.go                       # CLI runner for payload Shannon entropy checks
│   └── ztna-proxy/
│       └── main.go                       # CLI runner for Zero Trust policy evaluation
├── internal/
│   ├── auditledger/
│   │   ├── ledger.go                     # Block struct, SHA-256 chaining, JSON persistence, Verify()
│   │   └── ledger_test.go                # Unit tests for chaining, disk write & tamper detection
│   ├── compliance/
│   │   ├── auditor.go                    # Control mappings & attestation report writer
│   │   └── auditor_test.go               # Unit tests for report generation
│   ├── entropy/
│   │   ├── analyzer.go                   # Shannon entropy math & quarantine threshold logic
│   │   └── analyzer_test.go              # Unit tests for low vs. high entropy payloads
│   └── ztna/
│       ├── proxy.go                      # mTLS, posture, and risk-score authorization gate
│       └── proxy_test.go                 # Unit tests for allow/deny decision paths
├── docs/                                 # Architecture notes, diagrams, and runbooks
├── .gitignore                            # Ignores bin/, logs/, reports/, ledger/, *.o, *.out
├── go.mod                                # Go module root ([github.com/CyberProjects341/](https://github.com/CyberProjects341/)...)
├── Makefile                              # Targets: bpf, go, test, clean
└── README.md                             # Project documentation


4. Detailed Script, Package & Folder Breakdown
Root & Build Files
go.mod

What it does: Anchors the Go module path and Go version at the repository root so gopls, go vet, go test, and go build resolve internal/* imports consistently.

Output: Module metadata used by the Go toolchain (no runtime file output).

Makefile

What it does: Provides repeatable targets (bpf, go, test, clean) to compile C eBPF objects with clang, build bin/* binaries, run Go tests, and scrub generated artifacts.

Output: Compiled bpf/*.o objects (on Linux/WSL2) and bin/* CLI executables.

.gitignore

What it does: Prevents build outputs (bin/, *.o), runtime telemetry (logs/, ledger/), and generated reports (reports/) from polluting Git commits.

Output: Clean git status after running CLIs or tests.

.github/workflows/ci.yml

What it does: Runs automated checks on pushes and pull requests (go vet ./..., go test -v ./..., go build ./..., eBPF compilation, checksum/signing validation).

Output: Pass/fail status checks in GitHub Actions.

Kernel / eBPF Layer (bpf/)
bpf/netguard_xdp.c

What it does: Defines the XDP hook stub (netguard_xdp_filter) returning XDP_DROP to represent line-rate volumetric packet mitigation before socket allocation.

Output: bpf/netguard_xdp.o when compiled with a Linux BPF clang toolchain.

bpf/syscall_shield.lsm.c

What it does: Defines the BPF LSM stub (syscall_shield_block) returning -EPERM to model mandatory access control denials against privilege escalation or container escapes.

Output: bpf/syscall_shield.lsm.o when compiled with a Linux BPF clang toolchain.

Core Libraries & Unit Tests (internal/)
internal/auditledger/ledger.go & ledger_test.go

What it does: Initializes a genesis block, computes SHA-256 hashes across index/timestamp/event/subsystem/detail/previous-hash fields, appends new blocks, persists the chain to JSON, and verifies integrity (Verify()).

Output: ledger/chain.json (or immutable_audit_chain.json depending on variant) containing the ordered hash chain; tests verify valid chains and tamper detection.

internal/entropy/analyzer.go & analyzer_test.go

What it does: Calculates byte-frequency Shannon entropy (0.0–8.0 bits/byte) and flags payloads exceeding the configured length and threshold as potential encrypted/compressed exfiltration.

Output: logs/entropy_audit.json with timestamp, peer, shannon_entropy, and quarantine boolean.

internal/ztna/proxy.go & proxy_test.go

What it does: Evaluates access requests against zero-trust gates—valid mTLS certificate, minimum device posture score, and maximum risk score—while writing an audit record.

Output: logs/ztna_gateway_audit.json (or ztna_audit.json) plus an Authorized / Reason decision (ALLOW, DENY_MTLS, DENY_POSTURE, DENY_RISK).

internal/compliance/auditor.go & auditor_test.go

What it does: Maps ZeroGuard subsystems to compliance controls (e.g., NIST SP 800-53 SC-7/SI-4, SOC 2 CC6.1, ISO 27001 A.12.4) and exports an attestation JSON artifact.

Output: reports/compliance/attestation.json (or attestation_report.json).

CLI Entrypoints (cmd/)
cmd/audit-ledger/main.go — Exercises auditledger and prints block index and chain validity (block=1 valid=true).

cmd/entropy-analyzer/main.go — Exercises entropy on sample payloads and prints computed entropy and quarantine status.

cmd/ztna-proxy/main.go — Exercises ztna with a sample node context and prints allowed and reason.

cmd/compliance-auditor/main.go — Exercises compliance and prints the number of exported controls.

5. Engineering Challenges & Lessons Learned
Module Root & IDE (gopls) Mismatches

Challenge: Placing or leaving a go.mod above the project folder or opening the parent directory caused no required module provides package errors.

Resolution: Keep go.mod at the repository root, open that exact folder in the editor, and restart the Go language server.

Cross-Platform Build Boundaries (Windows vs. eBPF)

Challenge: Native Windows PowerShell does not provide Linux kernel headers or BPF clang targets for bpf/*.c.

Resolution: Keep Go tests/builds runnable on Windows while isolating make bpf to WSL2/Linux and GitHub Actions.

Git Remote, Auth & Working-Directory Friction

Challenge: HTTPS connection resets, unauthenticated gh CLI calls, running git remote add one directory above .git, and pushing before the GitHub repository existed (Repository not found) blocked initial publishing.

Resolution: Confirm cd into the .git folder, verify the exact GitHub repository slug exists, use authenticated SSH or a properly scoped token, and verify tracking with git branch -vv and git ls-remote --heads origin.

go vet ./...
go test -v ./...
go build ./...

# In WSL2 / Linux with clang installed
make bpf

---

## 7. PowerShell Command Reference

### Scaffolding & Go Build Commands

| Command | What It Does | Expected Output / Notes |
| :--- | :--- | :--- |
| `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` | Temporarily allows running local `.ps1` scripts in the current PowerShell window only. | No output; resets automatically when the terminal closes. |
| `& "C:\Projects\init-zeroguard-capstone.ps1"` | Runs the builder script to remove any stray parent `go.mod`, create UTF-8 (no-BOM) source/config files, and scaffold `bpf/`, `internal/`, `cmd/`, and `.github/workflows/`. | Prints `[+] Built ZeroGuard repository at ...` and exits `0`. |
| `Set-Location "C:\Projects\ZeroGuard & NetGuard-XDP\zeroguard-mesh-security"` | Moves the shell into the module root containing `.git` and `go.mod`. | Prompt updates to the `zeroguard-mesh-security` path. |
| `go mod tidy` | Reconciles `go.mod` and `go.sum` against imports in the module. | Exits `0` (zero-dependency Go 1.22 module stays minimal). |
| `go vet ./...` | Runs Go's static analyzer across all packages to catch suspicious constructs, format mismatches, or dead code. | Silent exit `0` when clean. |
| `go test -v ./...` | Executes every `*_test.go` suite (ledger chaining, tamper check, entropy thresholds, ZTNA rules, compliance export) with verbose logs. | `PASS` lines for each test and `ok` per package. |
| `go build ./...` | Compiles all packages and `cmd/*` entrypoints to verify there are no syntax, import, or type errors. | Exits `0`; does not place binaries in `bin/` unless `-o` is passed. |

### Git Remote, Commit & Push Commands

| Command | What It Does | Expected Output / Notes |
| :--- | :--- | :--- |
| `git status` / `git status -sb` | Shows working-tree changes, current branch, and upstream tracking/ahead-behind state. | `On branch main` / `nothing to commit, working tree clean` (or `## main...origin/main`). |
| `git log -1 --oneline` | Prints the latest commit hash and subject line on the current branch. | One line like `a1b2c3d feat: scaffold ZeroGuard...`. |
| `git remote -v` | Lists configured remote names and their fetch/push URLs. | `origin` lines showing HTTPS or SSH URL. |
| `git config --get remote.origin.url` | Reads the exact `origin` URL stored in `.git/config`. | Single URL string; useful for spotting typos or org mismatches. |
| `git remote add origin <url>` | Creates the `origin` remote when none exists yet (must be run inside the `.git` folder). | Silent exit `0`; fails if `origin` already exists. |
| `git remote set-url origin <url>` | Replaces the `origin` URL (for example, switching between HTTPS and `git@github.com:...` SSH). | Silent exit `0`. |
| `git push -u origin main` | Pushes local `main` to `origin` and sets `origin/main` as its upstream tracking branch (`-u`). | `* [new branch] main -> main` on first push. |
| `git fetch origin` | Downloads remote branch/tag refs from GitHub without merging into your working tree. | Updates `refs/remotes/origin/*`. |
| `git branch -vv` | Displays local branches with their upstream remote branch and divergence status. | `main <sha> [origin/main] ...` once tracked. |
| `git ls-remote --heads origin` | Queries the remote directly for branch heads to verify repository reachability. | `<sha>\trefs/heads/main` when accessible. |

### Network, Proxy, Auth & Cleanup Commands

| Command | What It Does | Expected Output / Notes |
| :--- | :--- | :--- |
| `git config --list --show-origin \| Select-String "proxy\|ssl\|http\."` | Shows where any proxy, SSL, or HTTP Git settings are defined (system, global, or local). | Matching config lines with file paths, if any. |
| `git config --unset --global http.proxy` / `https.proxy` | Removes stale global HTTP/HTTPS proxy overrides that can trigger TLS resets. | Silent exit `0` (or exit `5` if unset). |
| `git config http.postBuffer 524288000` | Raises Git's HTTP POST buffer to ~500 MB for larger HTTPS pushes. | Silent exit `0`. |
| `$env:GIT_CURL_VERBOSE="1"` / `Remove-Item Env:GIT_CURL_VERBOSE` | Enables/disables verbose `libcurl` transport logs for the current PowerShell session. | Detailed TLS/HTTP handshake trace during `git push`. |
| `curl.exe -I https://github.com` (and `-4` variant) | Calls Windows' `curl.exe` to check HTTP headers or IPv4 connectivity. | HTTP response headers or socket/reset error. |
| `ssh -T git@github.com` | Tests SSH key authentication against GitHub on port 22. | `Hi <user>! You've successfully authenticated...` (no shell is expected). |
| `Get-Command gh -ErrorAction SilentlyContinue` | Checks whether GitHub CLI is installed without throwing a terminating error if missing. | Command metadata if installed. |
| `gh auth status` / `gh auth login` / `gh auth logout -h github.com` | Checks, starts, or clears GitHub CLI authentication. | Logged-in host summary or unauthenticated prompt. |
| `$env:GH_TOKEN = "..."` / `Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue` | Sets/clears a session-scoped token for `gh` commands so it isn't written to disk by the command. | Avoid leaving tokens in scripts or shared shell histories. |
| `@("protocol=https", "host=github.com", "") \| git credential-manager erase` | Sends Git's credential protocol payload to erase a cached `github.com` HTTPS entry from Git Credential Manager. | Silent exit `0`; next HTTPS push re-prompts. |
| `git for-each-ref --format="..." refs/heads` | Formats local branch names alongside their upstream ref and tracking bracket (`gone`, `ahead`, `behind`). | Single-line summary per local branch. |
| `git show-ref --heads --remotes` | Lists all local and remote-tracking branch refs and their commit SHAs. | `refs/heads/...` and `refs/remotes/origin/...` lines. |
| `git config --show-origin --get-regexp "..."` | Audits effective Git config keys (`remote.origin.*`, `branch.main.*`, `url.*.insteadof`, proxies) with source files. | Key/value lines prefixed by config file path. |



Write-Section "4. Environment Token Check"
$envTokens = Get-ChildItem Env: | Where-Object { $_.Name -match '^(GH_|GITHUB_)' }
if ($envTokens) {
    $envTokens | Select-Object Name | Format-Table -AutoSize
} else {
    Write-Host "No GH_* or GITHUB_* environment variables set in this session."
}

if ($ClearCredentials) {
    Write-Section "5. Credential Cleanup"
    Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:GITHUB_TOKEN -ErrorAction SilentlyContinue

    @("protocol=https", "host=github.com", "") | git credential-manager erase

    if (Get-Command gh -ErrorAction SilentlyContinue) {
        gh auth logout -h github.com 2>$null
        gh auth status || $true
    }
    Write-Host "Session tokens cleared and github.com HTTPS credential erased."
}
