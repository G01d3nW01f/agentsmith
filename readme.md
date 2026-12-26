
# agentsmith

**DNS-driven Attack Surface Mapper**

`agentsmith` is a passive DNS-driven attack surface mapping tool written in Rust.

It collects public DNS records, analyzes DNS-based email security configurations, and identifies external services based on DNS evidence.

The project follows the UNIX philosophy:

- Do one thing well.
- Keep things simple.
- Prefer small, composable components.
- Avoid unnecessary features and complexity.

---

## Features

### DNS Enumeration

Collects the following DNS record types:

- A
- AAAA
- MX
- NS
- TXT
- CNAME
- CAA
- SRV

### DNS Security Analysis

Analyzes DNS configurations and identifies potential issues.

Currently supported checks:

- SPF record presence
- Multiple SPF records
- SPF `+all` policy
- MX record presence
- Null MX configuration
- DMARC record presence
- Multiple DMARC records
- DMARC policy (`none`, `quarantine`, `reject`)

### SaaS / External Service Discovery

Identifies external services using DNS record fingerprints.

Currently supported services:

- Cloudflare
- Google Workspace
- Microsoft 365
- SendGrid
- Amazon SES

Service identification is heuristic-based. DNS evidence does not necessarily prove that a service is actively used.

---

## Requirements

- Rust
- Cargo

The project uses the following major dependencies:

- Tokio
- Hickory Resolver
- Serde
- Clap
- Tracing
- Chrono
- Colored
- Anyhow

---

## Installation

Clone the repository:

```bash
git clone https://github.com/G01d3nW01f/agentsmith.git
cd agentsmith
```

Build the project:

```bash
cargo build --release
```

The executable will be available at:

```bash
./target/release/agentsmith
```

---

## Usage

Run a scan against a domain:

```bash
cargo run -- example.com
```

Or execute the release binary:

```bash
./target/release/agentsmith example.com
```

### Example

```text
▄▀█ █▀▀ █▀▀ █▄░█ ▀█▀   █▀ █▀▄▀█ █ ▀█▀ █░█
█▀█ █▄█ ██▄ █░▀█ ░█░   ▄█ █░▀░█ █ ░█░ █▀█

DNS-driven Attack Surface Mapper

[*] Target: example.com
[*] Initializing DNS resolver...
[+] DNS resolver initialized.
[*] Starting DNS enumeration...
[+] DNS enumeration completed: 9 records found.

[*] Starting DNS analysis...
[+] DNS analysis completed.

[*] DNS Analysis Results:

[!] [Info] Null MX detected

[*] Starting SaaS discovery...
[+] SaaS discovery completed: 1 services identified.

[*] Discovered Services:

[+] Cloudflare (DNS / CDN / Security)
    Confidence: 95%

[+] Scan completed.
```

*Output is an illustrative example. Actual results depend on the target domain and its DNS configuration.*

---

## Project Structure

```text
agentsmith/
├── Cargo.toml
└── src/
    ├── main.rs
    ├── dns/
    │   ├── analysis.rs
    │   ├── discovery.rs
    │   ├── lookup.rs
    │   ├── records.rs
    │   ├── resolver.rs
    │   └── mod.rs
    └── utils/
        ├── banner.rs
        ├── cli.rs
        ├── engine.rs
        ├── logger.rs
        ├── mod.rs
        ├── output.rs
        └── time.rs
```

### Module Responsibilities

| Module | Responsibility |
|---|---|
| `dns/lookup.rs` | DNS record enumeration |
| `dns/resolver.rs` | DNS resolver initialization |
| `dns/analysis.rs` | DNS security analysis |
| `dns/discovery.rs` | SaaS and external service identification |
| `dns/records.rs` | DNS scan result data structures |
| `utils/cli.rs` | Command-line argument parsing |
| `utils/engine.rs` | Scan execution orchestration |
| `utils/output.rs` | Console output formatting |
| `utils/logger.rs` | Logging initialization |
| `utils/time.rs` | Timestamp utilities |
| `utils/banner.rs` | Application banner |

---

## Design Philosophy

`agentsmith` is intentionally focused on DNS-driven attack surface mapping.

It does not aim to become an all-in-one security scanner.

The project prioritizes:

1. Accurate DNS data collection.
2. Meaningful DNS security analysis.
3. Evidence-based service identification.
4. Simple and maintainable implementation.
5. Machine-readable output and interoperability.

External data sources and unrelated discovery techniques are kept outside the core scope unless they directly support the project's DNS-driven purpose.

---

## Scope and Limitations

Current implementation is focused on passive DNS collection and analysis.

It does not currently perform:

- Active port scanning
- Vulnerability exploitation
- HTTP endpoint crawling
- Certificate Transparency-based subdomain discovery
- Active brute-force subdomain enumeration

DNS records and service fingerprints are observations, not definitive proof of an organization's infrastructure or service usage.

Some DNS configurations may produce false positives or false negatives.

---

## Responsible Use

Use `agentsmith` only against domains you own or are explicitly authorized to assess.

The tool is designed for passive DNS-based reconnaissance.

Always respect applicable laws, organizational policies, and third-party service terms.

---

## Development

Check the project:

```bash
cargo check
```

Run in development mode:

```bash
cargo run -- example.com
```

Build an optimized release:

```bash
cargo build --release
```

---

## Roadmap

Potential future improvements:

- [ ] Improve DNS response classification (NXDOMAIN, NODATA, SERVFAIL, timeout)
- [ ] Improve SPF and DMARC parsing
- [ ] DNS record deduplication
- [ ] JSON report output
- [ ] HTML report output
- [ ] Scan history
- [ ] DNS change detection and diff
- [ ] Improved SaaS fingerprint database
- [ ] Unit and integration tests

Features will be added selectively to preserve the project's focused design.

---


