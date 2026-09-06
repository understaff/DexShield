# DexShield paper (draft)

Draft of the research paper on DexShield:
*"DexShield: An Open, Diversified and LLM-Measured Android Application
Protection Platform."*

- `dexshield.tex` — the paper source (self-contained `article` class; only
  standard packages, compiles on any TeX distribution).
- `refs.bib` — bibliography.

## Build

With a local TeX installation:

```bash
pdflatex dexshield
bibtex   dexshield
pdflatex dexshield
pdflatex dexshield
```

Or drop both files into [Overleaf](https://www.overleaf.com/) and compile.

## Status

Draft. The reproducible artifacts it cites live in the repo:
- Per-build diversification: `dex/` (see PR #3).
- LLM-resistance benchmark: `bench/llm-resistance/` (protocol, corpus, pilot).
- Device-verified DEX backend and native RASP: `dex/`, `rasp-native/`.

The paper is explicit that the individual protection techniques are not novel;
the contribution is the open, diversified, measurable platform. Evaluation is
preliminary (few apps, two devices, single-sample LLM pilot) and the limitations
section says so.
