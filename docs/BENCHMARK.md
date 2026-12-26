# Benchmark

How well Saber finds known flaws. Run on 2026-12-26 with `claude-agent/sonnet`.

```sh
node bench/run.ts <label>                      # scanners; no model
node bench/triage-eval.ts <label> 4            # triage, after run.ts
node bench/review-eval.ts <label> 60 juice-shop # AI review, after run.ts
```

Corpora are fetched at pinned commits (`bench/corpus.json`) into Saber's data directory. Raw numbers are in `bench/results/`.

## Scanners

OWASP Benchmark score is true-positive rate minus false-positive rate, averaged over categories. 0 is guessing, 100 is perfect. Odd-numbered cases were held out: rules were written looking only at even ones.

| Held-out half | Before | Now, all findings | Now, medium and above |
|---|---|---|---|
| Java score | 29.5 | 57.8 | 74.9 |
| Java recall / false-positive rate | 53 / 28 | 94 / 34 | 90 / 15 |
| Python score | 17.7 | 37.8 | 50.3 |
| Python recall / false-positive rate | 48 / 10 | 86 / 29 | 82 / 22 |

Known flaws found in vulnerable apps:

| App | Before | Scanners | With AI review | Note |
|---|---|---|---|---|
| DVNA (14) | 2 | 9 | 12 | held out until rules were frozen |
| NodeGoat (13) | 3 | 6 | 13 | seen during development |
| Juice Shop (29) | 0 | 12 | 19 | used during development |

## Triage

Held-out Benchmark findings, a few per category, with names and comments removed.

| | Real findings kept | Traps dismissed |
|---|---|---|
| Java (44 real, 25 traps) | 44 (6 left as needs review) | 20 |
| Python (50 real, 29 traps) | 50 (1 needs review) | 28 |

If these rates held across all cases, the medium-and-above Java score would be roughly 87 and Python roughly 81. That is an extrapolation, not a measurement.

## Read these numbers with care

- The model has very likely seen these public apps and benchmarks in training. Anonymizing reduces that but does not remove it. Real code will score worse.
- Model runs were done once; results vary between runs.
- The answer keys for DVNA and NodeGoat were written by the tool's author (an AI agent) from those projects' documentation and code.
- Line recall counts a finding within two lines of a known flaw, whatever it calls it.
- Benchmark categories favour injection and crypto flaws. Nothing here measures dependency, secret, IaC or CI accuracy.
- Recall on apps says nothing about noise: Juice Shop produced 170 code findings, many in test and script folders.
- Nothing here measures web, image, model-file, AI, Kubernetes or cloud accuracy. Those were checked on a few samples only.

## Self-score

A judgement by the tool's author, not a measurement.

| Area | Score /10 | Why |
|---|---|---|
| Injection and crypto flaws, Java | 8 | 90% recall, 15% false positives before triage |
| Injection and crypto flaws, Python | 6 | Traps and cross-file helpers still hurt |
| JavaScript and TypeScript | 5 | 9 of 14 unseen with scanners; new, hand-written rules |
| Logic and access-control flaws | 6 | AI review only; not measured on private code |
| Triage | 8 | No real finding dismissed, small sample |
| Noise and prioritisation | 5 | Grouping and test-code ranking; no dependency reachability |
| Breadth | 6 | Every target type exists; three are experimental |
| Proven on real projects | 2 | Public benchmarks and samples only |

**Overall: ready for an early open-source release labelled 0.1. Not ready to be relied on as anyone's only security check.**

## Next improvements

1. Try it on real projects and record false positives and misses.
2. Cross-file taint (Opengrep `--enable-interfile`).
3. Reachability for dependency findings.
4. Benchmarks for secrets, IaC, CI and web, and a private corpus the model cannot have seen.
