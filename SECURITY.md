# Security policy

## Scope and support

This repository is a development project; only the current default branch is maintained on a best-effort basis. There is no guaranteed response time or security certification.

Use only authorized URLs; local or private hosts are allowed for authorized lab testing. This is a CLI, not a hardened public URL-fetching service. No redirect traversal or active exploitation. Header findings are not confirmed vulnerabilities. Avoid URLs with sensitive query parameters; selected header values and cookie names can still contain sensitive details.

## Responsible disclosure

For suspected vulnerabilities, prefer the repository's [Security tab](https://github.com/0xCLUTCH404/CLUTCH-WebAudit/security) if private vulnerability reporting is enabled. Otherwise contact [the maintainer](https://github.com/0xCLUTCH404) privately through a method you already have permission to use; do not post exploit details, credentials or personal data in a public issue. Include affected revision, impact, a minimal sanitized reproduction and suggested mitigation. Wait for coordination before public disclosure.

Only test systems and data you own or have explicit permission to assess.

## Studio preview boundaries

HAR files can contain secrets: inputs stay local; reports omit URL paths/queries, credentials, cookie names/values and bodies. Findings are observations, not vulnerability confirmation. TLS is one explicitly approved handshake, not an active scanning proxy.

Review exports and use authorized data only. This preview has not undergone independent security assessment.
