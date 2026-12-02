# Security Policy

SecureForge is an attack simulation tool, so a weakness in the platform itself can hand an attacker a ready-made offensive toolkit inside a lab network. We take reports about it seriously.

## Supported Versions

SecureForge has no tagged releases yet. Security fixes are applied to the `main` branch only.

## Reporting a Vulnerability

**Do not open a public issue, discussion, or pull request for security problems.**

Report privately through GitHub: go to the repository's **Security** tab and click **Report a vulnerability**. This opens a private advisory visible only to you and the maintainers.

Please include:

- The affected component (`bas_engine` API, a specific attack module, the dashboard, Docker/Kubernetes manifests)
- The commit hash you tested against
- Steps to reproduce, or a proof of concept
- The impact as you understand it

We aim to acknowledge reports within 3 days and to agree on a disclosure timeline with you once the issue is confirmed. You will be credited in the advisory unless you prefer otherwise.

## Scope

In scope: vulnerabilities in SecureForge itself, for example:

- Authentication or authorization bypass on the API or dashboard
- Bypassing target validation (SSRF protections, the `LAB_TARGETS` allowlist) so that modules can hit unintended hosts
- An attack module that acts outside its documented behavior, such as a "safe" module making destructive changes
- Injection, XSS, or path traversal in the API or dashboard
- Leakage of secrets, credentials, or simulation findings
- Insecure defaults in the shipped `docker-compose.yml` or `kubernetes/` manifests

Out of scope:

- Findings that SecureForge reports about your own targets. That is the tool working as intended.
- Known vulnerabilities in third-party dependencies, unless you can show they are exploitable through SecureForge. Dependency updates are handled by Dependabot.
- Issues that only exist in deployments that ignore the hardening guidance in the README ("Security Considerations for the Platform").

## Authorized Use

Testing SecureForge for vulnerabilities is welcome. Pointing SecureForge at systems you are not authorized to test is not. See the Legal Disclaimer in the README.
