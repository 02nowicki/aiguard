# Security Policy

## Reporting a Vulnerability

Because `aiguard` is a quality and security governance framework for AI coding agents, we take security issues seriously — including:

- Bypass vectors for `Protected Paths`, `Command Guard`, or `Diff Ratchet Guard`
- Failures in secret detection or log redaction (`Secret Redactor`)
- Unsafe command execution or path traversal in CLI / hook adapters

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, report vulnerabilities privately using **GitHub Private Vulnerability Reporting** (*Security → Advisories → Report a vulnerability*) on this repository.

Include:
- Affected component and version (`aiguard --version`)
- Minimal reproduction steps or payload
- Impact assessment and suggested fix (if known)

## Scope Note

Local workspace hooks in some agent harnesses fail open on script errors by design. Production enforcement **must always** rely on the independent fail-closed CI gate (`aiguard check --tier 2`) and OS/container sandboxing.
