# Security Policy

## Supported Versions

Only the current `0.5.x` release line receives security fixes. Earlier `0.x` releases are unsupported.

| Version | Supported          |
| ------- | ------------------ |
| 0.5.x   | :white_check_mark: |
| < 0.5   | :x:                |

## Reporting a Vulnerability

Please do **not** report security vulnerabilities, real credentials, or exploitable log payloads in public GitHub issues.

- **Preferred private channel**: Open a private [GitHub Security Advisory](https://github.com/Iwen-source/dsh-agent-behavior-analyst/security/advisories/new) in this repository.
- **What to include**: Affected file/module, minimal sanitized reproduction steps or input, expected vs. actual behavior, and impact assessment.
- **Response targets**:
  - Initial acknowledgement within **72 hours**.
  - Triage and remediation plan shared privately within **7 days** for confirmed vulnerabilities.
  - Coordinated disclosure once a fix is ready.

For non-security bugs or feature requests, please open a standard GitHub Issue without attaching unredacted personal logs.

## Trust & Security Boundaries

`dsh-agent-behavior-analyst` is designed as a **read-only local log analyzer** handling potentially untrusted session transcripts:

1. **Untrusted log content**: All log text (messages, tool arguments, tool outputs, summaries) is treated strictly as passive data, never as instructions to execute.
2. **Automatic redaction (defense in depth, not a mathematical guarantee)**: Both CLI outputs and `scanlib.cli.scan()` apply built-in redaction for common credentials, private keys, emails, phone numbers, ID numbers, private IPs, and OS user home segments. Always use `--redact-paths` and manually review reports before sharing externally.
3. **Decompression safety**: `.zstd` logs default strictly to pure-Python `zstandard` with a 64 MiB window cap, 512 MiB output limit, and frame-completeness verification. External decompressors (`node` / `zstd` / `7z`) are disabled by default and require explicit `--allow-external-decompressors` (restricted to trusted system directories and validated targets).
4. **Filesystem scope**: Directory enumeration (`--list`, directory scan) and `--link-subagents` are restricted by default to the five supported client session roots unless `--allow-outside-session-roots` is explicitly passed. Windows NTFS Alternate Data Streams (ADS) are unconditionally blocked.
5. **Skill locator trust boundary**: `SKILL.md` resolves the scanner strictly from host-injected variables (`${CLAUDE_SKILL_DIR}`, `DSH_SKILL_DIR`) or fixed global user installation roots, never falling back to relative paths in the current working directory.
