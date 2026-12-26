# Contributing

```sh
npm ci
npm test
npm run typecheck
```

Node 24 or newer runs the TypeScript directly; there is no build step for the CLI.

## Adding a scanner

1. Add an adapter in `packages/tools/`.
2. Pin its image by sha256 digest in `locks/`. Never use a floating tag.
3. Run scanners as separate processes. Do not vendor or link their code.
4. A failure must be reported as `failed`, never as an empty result.
5. Stop the scanned target from configuring or silencing the tool.
6. Add a parser test using real, trimmed output, with secrets and personal data removed.

## Rules and prompts

Run the benchmark before and after (`docs/BENCHMARK.md`). Do not write rules that only match a benchmark's own helper names.

## Not accepted

Denial-of-service, antivirus or EDR evasion, phishing, persistence or command-and-control features.
