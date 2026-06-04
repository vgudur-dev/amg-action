# Agent Memory Guard - GitHub Action

[![OWASP](https://img.shields.io/badge/OWASP-Agent%20Memory%20Guard-blue)](https://github.com/OWASP/www-project-agent-memory-guard)

Scan your AI agent memory stores, prompt templates, and test fixtures for prompt injection attacks as part of your CI/CD pipeline.

## Why?

AI agents with persistent memory are vulnerable to **memory poisoning** — where malicious inputs disguised as memories persist across sessions and silently influence future agent behavior. This GitHub Action catches these attacks before they reach production.

## Usage

```yaml
name: Memory Security Scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: vgudur-dev/amg-action@main
        with:
          scan-path: './data/memories'
          threshold: '0.7'
          fail-on-detection: 'true'
```

## Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `scan-path` | Directory to scan | `.` |
| `file-patterns` | Glob patterns (comma-separated) | `**/*.json,**/*.yaml,**/*.yml,**/*.txt,**/*.md` |
| `threshold` | Risk score threshold (0.0-1.0) | `0.7` |
| `fail-on-detection` | Fail workflow on detection | `true` |
| `config-file` | Custom AMG config path | `` |

## Outputs

| Output | Description |
|--------|-------------|
| `scan-results` | JSON summary of results |
| `total-scanned` | Total entries scanned |
| `detections` | Number of detections |
| `clean` | Whether all entries passed |

## What it detects

- Prompt injection patterns hidden in memory entries
- Role-hijacking attempts (`ignore previous instructions...`)
- Encoded/obfuscated payloads designed to bypass naive filters
- Instruction-like content masquerading as data
- Cross-session persistence attacks

## Performance

Agent Memory Guard scans at ~59us per entry with zero external dependencies. Even large memory stores (10K+ entries) complete in seconds.

## Links

- [OWASP Agent Memory Guard](https://github.com/OWASP/www-project-agent-memory-guard)
- [PyPI Package](https://pypi.org/project/agent-memory-guard/)

## License

MIT
