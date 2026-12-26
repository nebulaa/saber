# Security policy

Saber reads hostile input by design, so bugs that let a scanned target influence the host, silence a scanner, forge a result or leak data are security issues.

## Reporting

Use GitHub private vulnerability reporting ("Report a vulnerability" on the repository's Security tab). Do not open a public issue. Include the version or commit and a minimal target that reproduces the problem.

## In scope

- Code execution or file access on the host caused by a scanned target.
- A target suppressing findings or making a failed scan look clean.
- Bypassing the scope file, or the confirmation before a pull request.
- Secrets or source leaving the machine outside the documented model calls.
- Access to the dashboard without its token.

## Design notes and known limits

See `threat-model/`. Scanners run in containers, but Docker access is equivalent to root on the host, and the containers are not a boundary against a kernel exploit.
