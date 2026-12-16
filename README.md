<div align="center">

# ResetPoison

**Proves password-reset link poisoning end-to-end: the emailed link must reach your own Burp Collaborator host, not just reflect a header.**

[![build](https://github.com/BegdeBekir/ResetPoison/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/ResetPoison/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/ResetPoison?label=release&color=orange)](https://github.com/BegdeBekir/ResetPoison/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

**ResetPoison – Password Reset Poisoning Tester** drives a password-reset flow and proves, with Burp
Collaborator, that the **emailed reset link** used a host you injected. It tests one thing: does the application build the link in a **password-reset** (or invite,
magic-link, email-verification) email from a **client-controlled host value**? It replays the reset request for a
**test account you own** once per host input (Host, X-Forwarded-Host and the other forwarded-host headers, the
absolute-URI request line), each carrying its **own Burp Collaborator host**. When the delivered email's link points
at that host, opening it (or a mail scanner prefetching it) produces a Collaborator interaction, and that interaction
proves which input the application trusted. A host that is merely reflected in the HTTP response is reported
separately and is not treated as a vulnerability. ResetPoison does not scan arbitrary requests for Host-header
reflection: it only drives the reset flow you select, one input at a time, after a control replay.

## Features

- **Drives the password-reset flow end-to-end**: replays your captured reset (invite, magic-link, verification) request and proves that the link in the **delivered email** pointed at your host; it never scans arbitrary requests for Host-header reflection.
- **Proof by out-of-band interaction**: a finding is reported only when Collaborator sees the host that was injected through one specific input, i.e. the emailed link really pointed at the tester's host.
- **One Collaborator host per input**, sent one at a time, so the finding is attributed to the exact header or request-line form that the application trusted.
- **Control replay first**: the unchanged request must reproduce the captured success response; if it does not (single-use CSRF token, rate limit, captcha) the run stops as **UNVERIFIABLE** before any variant is sent.
- **Clear verdicts**: CONFIRMED, REFLECTED-ONLY (host echoed in the response, no interaction), NO EFFECT, REJECTED (non-success status), NOT SENT (cap reached).
- **Email-friendly safety**: explicit context-menu action only, an "this is my own test account" confirmation, the account identifier is never changed, delay between variants (default 5 s), a hard cap of variants per run, one request per variant (no retries that would send duplicate emails), runs queued one at a time, Stop button.
- Configurable inputs (any header name, `Host`, `absolute-uri`, `absolute-uri+host`) with inline validation (invalid lines are shown in red and reported as NOT SENT rows), Collaborator poll window, in-scope only.
- **One shared Collaborator poller** (every 3 s, only while a run waits, stopped on unload), with a poll-failure counter in the tab.
- **No degraded mode**: without Burp Collaborator the action is disabled and a banner says what to enable; ResetPoison never falls back to reflection-only results.
- Results table with the captured request, control and variant evidence, one High/Firm Burp issue per confirmed input, HTML / Markdown report export, results saved in the project.

## Compared with similar extensions

ResetPoison is not a Host-header scanner. **Active Scan++** and **Host Header Inchecktion** (like Burp Scanner's own host header checks and Param Miner's header guessing) send modified Host / forwarded-host headers to the requests they audit and report **reflection**, routing or cache effects, generically, on any request. None of them drives a password-reset flow and proves that the **emailed link** used the injected host. ResetPoison does only that, and leaves generic Host-header testing to them:

- It replays **one reset request you choose**, for **your own test account**, and reports a vulnerability only on an **out-of-band interaction** with a Collaborator host that was injected through **one specific input**, so the finding names the exact header or request-line form the reset email trusted. A host that is merely echoed in the page is shown as REFLECTED-ONLY, never as a finding.
- It sends the inputs **one at a time** (one email each), after a **control replay** that must reproduce the captured success response; when the flow cannot be replayed (single-use tokens, rate limits) it stops as UNVERIFIABLE before sending anything else.
- It is built for a flow that **sends real emails**: explicit action only, own-account confirmation, unchanged account identifier, delay, per-run cap, no retries. It has no generic reflection mode and no scan check.

## How it works

1. **Control**: the captured reset request is replayed unchanged; it must return the same success response.
2. **Variants**: for each host input, one request carrying a fresh Collaborator host in that input only. Body, cookies
   and the account identifier stay exactly as captured. A delay separates the requests, and a cap limits them.
3. **Poll**: one shared poller queries Collaborator every 3 seconds while a run waits, during the run and for a
   configurable window after the last variant (the run stops early when every variant has an interaction, and always
   waits for one poll that started after the last variant was sent).
4. **Verdict per input**:

| Verdict | Meaning |
|---|---|
| **CONFIRMED** | Collaborator received an interaction for this input's host: the reset link was built from it. High issue. |
| **REFLECTED-ONLY** | The host appears in the HTTP response, but nothing contacted it. Not reported as an issue. |
| **NO EFFECT** | Success response, no reflection, no interaction within the window. |
| **REJECTED** | The variant got a non-success response, so no email is expected. |
| **UNVERIFIABLE** | The control replay did not reproduce the captured response; nothing else was sent. |
| **NOT SENT** | The per-run cap was reached or the run was stopped. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`ResetPoison.jar`** from the [latest release](https://github.com/BegdeBekir/ResetPoison/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **ResetPoison** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Create (or use) a **test account you own** in the target application, with a mailbox you can read.
2. Request a password reset for it through the browser (proxied by Burp) so the reset request appears in Proxy history.
3. In the **ResetPoison** tab, tick **The account in the reset request is my own test account**; adjust the delay, cap and poll window if needed.
4. Right-click the reset request → **ResetPoison: test this reset request**.
5. Open each link in the test emails you receive within the poll window (raise the window if you open them by hand), or let the mail client / scanner fetch them. Red rows are CONFIRMED inputs; the Collaborator column shows the interaction type and time.

Burp Collaborator (Burp Suite Professional) is required. Without it (Burp Community, or Collaborator disabled in Settings > Project > Collaborator) the tab shows a warning banner and the menu action is disabled; nothing is sent.

ResetPoison is a manual tool on purpose, not an active scan check: every request sends a real email to the account in the captured request, so each run needs your confirmation that the account is your own, and the proof (the email being delivered and its link opened or prefetched) can take minutes.

## Settings

- **Host inputs to test**: one per line; any header name (sent with the Collaborator host as its value; `Forwarded` uses `host=`), `Host` (the Host header itself), `absolute-uri` (absolute request line with the Collaborator host, Host unchanged), `absolute-uri+host` (absolute request line with the real host, Host = Collaborator host). Order matters: the cap cuts from the end.
- **The account in the reset request is my own test account**: required for every run; not remembered between sessions.
- **Delay between requests (seconds)**: default 5.
- **Collaborator poll window after the last variant (seconds)**: default 60.
- **Maximum variants per run (emails)**: default 10.
- Invalid input lines are shown in red under the list and, when a run starts, reported as NOT SENT rows.
- **Only test in-scope requests**, **Report CONFIRMED inputs as Burp issues**.

Burp Collaborator and Burp issues need Burp Suite Professional; without Collaborator the action is disabled and the tab says why.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

Password reset link poisoning (High, Firm): the link in a reset / invite / verification email was built from a client-controlled host input, proven by a Burp Collaborator interaction for the host injected through that input.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| ResetPoison tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/ResetPoison.jar`.

```bash
git clone https://github.com/BegdeBekir/ResetPoison.git
cd ResetPoison
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/ResetPoison.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.resetpoison` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/ResetPoison/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/resetpoison/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| **ResetPoison** (this one) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
