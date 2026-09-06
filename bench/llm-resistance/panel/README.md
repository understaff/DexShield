# Independent multi-LLM panel

Runs the 3-task reverse-engineering benchmark across several LLMs via their APIs,
so the resistance numbers are not single-rater. It auto-scores **T3 (secret
extraction)** objectively — does the model output the exact ground-truth secret?
— and saves raw answers for T1/T2 human/rater scoring.

## Prerequisites

Generate the protected disassembly first:

```bash
bash bench/llm-resistance/run-corpus.sh   # writes out/<sample>.protected.smali.txt
```

## Run

No third-party deps. Enable a provider by setting its key; models are
comma-separated:

```bash
ANTHROPIC_API_KEY=...  ANTHROPIC_MODELS=claude-sonnet-4-5,claude-opus-4-1 \
OPENAI_API_KEY=...      OPENAI_MODELS=gpt-4o \
python3 bench/llm-resistance/panel/run_panel.py
```

Output: `panel/out/<model>/<sample>.txt` (raw answers) + `panel/out/summary.json`
(objective T3 recovery rate per model). Costs are billed to your own API keys.

The harness ships without keys and does nothing until one is set — safe to commit.
