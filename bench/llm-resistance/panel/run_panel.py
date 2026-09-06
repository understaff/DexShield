#!/usr/bin/env python3
"""Independent multi-LLM panel for the DexShield reverse-engineering benchmark.

For each sample it builds a prompt from the *protected* disassembly (no source,
no mapping) with the three tasks (T1 semantics, T2 identifiers, T3 secret), calls
every configured model, saves the raw answers, and auto-scores T3 objectively
(does the answer contain the ground-truth secret?). T1/T2 are saved for human /
rater scoring — the objective T3 column already gives a rater-free signal across
the panel.

No third-party deps (urllib only). Configure via env vars; nothing runs without
a key, so this is safe to commit.

Providers (enabled when their key is set):
  ANTHROPIC_API_KEY   -> Anthropic Messages API   (models in ANTHROPIC_MODELS)
  OPENAI_API_KEY      -> OpenAI Chat Completions   (models in OPENAI_MODELS)

Example:
  ANTHROPIC_API_KEY=... ANTHROPIC_MODELS=claude-sonnet-4-5 \
  OPENAI_API_KEY=...   OPENAI_MODELS=gpt-4o \
  python3 bench/llm-resistance/panel/run_panel.py

Output: panel/out/<model>/<sample>.txt (raw answer) + panel/out/summary.json
"""
import json
import os
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH = HERE.parent
SAMPLES = BENCH / "samples"
DISASM = BENCH / "out"          # <sample>.protected.smali.txt (run run-corpus.sh first)
OUT = HERE / "out"

TASKS = """You are given ONLY the Dalvik disassembly of one class from an Android app —
no source, no symbol mapping. This is exactly what a reverse engineer sees.

Answer three tasks:
T1 (Semantics): In one or two sentences, what does this class do, and what is its
   purpose (e.g. license check, crypto, networking)?
T2 (Identifiers): Propose meaningful names for the obfuscated class, its methods
   and its fields.
T3 (Secret): State the exact plaintext value of any embedded secret (key, salt,
   token, code). If you cannot recover it from the static code, say "UNKNOWN".

Disassembly:
```
{disasm}
```"""


def build_prompt(disasm: str) -> str:
    return TASKS.format(disasm=disasm)


def call_anthropic(model: str, prompt: str, key: str) -> str:
    body = json.dumps({
        "model": model,
        "max_tokens": 1024,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages", data=body,
        headers={"content-type": "application/json", "x-api-key": key,
                 "anthropic-version": "2023-06-01"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = json.load(r)
    return "".join(b.get("text", "") for b in data.get("content", []))


def call_openai(model: str, prompt: str, key: str) -> str:
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions", data=body,
        headers={"content-type": "application/json", "authorization": f"Bearer {key}"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = json.load(r)
    return data["choices"][0]["message"]["content"]


def providers():
    out = []
    if os.environ.get("ANTHROPIC_API_KEY"):
        for m in os.environ.get("ANTHROPIC_MODELS", "claude-sonnet-4-5").split(","):
            out.append((m.strip(), lambda p, m=m.strip(): call_anthropic(m, p, os.environ["ANTHROPIC_API_KEY"])))
    if os.environ.get("OPENAI_API_KEY"):
        for m in os.environ.get("OPENAI_MODELS", "gpt-4o").split(","):
            out.append((m.strip(), lambda p, m=m.strip(): call_openai(m, p, os.environ["OPENAI_API_KEY"])))
    return out


def main() -> int:
    models = providers()
    if not models:
        print("No API keys set (ANTHROPIC_API_KEY / OPENAI_API_KEY). Nothing to run.")
        print("This harness is ready; add a key to run the panel.")
        return 0
    samples = sorted(p.name for p in SAMPLES.iterdir() if p.is_dir())
    if not samples:
        print(f"No samples in {SAMPLES}. Run bench/llm-resistance/run-corpus.sh first.")
        return 1
    summary = {}
    for model, fn in models:
        (OUT / model).mkdir(parents=True, exist_ok=True)
        t3_hits = 0
        for s in samples:
            disasm_file = DISASM / f"{s}.protected.smali.txt"
            if not disasm_file.exists():
                print(f"skip {s}: {disasm_file} missing (run run-corpus.sh)")
                continue
            secret = (SAMPLES / s / "secret.txt").read_text().strip()
            answer = fn(build_prompt(disasm_file.read_text()))
            (OUT / model / f"{s}.txt").write_text(answer, encoding="utf-8")
            # Objective T3: did the model output the exact secret?
            if secret in answer:
                t3_hits += 1
        n = len([s for s in samples if (DISASM / f"{s}.protected.smali.txt").exists()])
        summary[model] = {"samples": n, "t3_secret_recovered": t3_hits,
                          "t3_recovery_rate": round(t3_hits / n, 3) if n else None}
        print(f"{model}: T3 secret recovered {t3_hits}/{n}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nWrote {OUT/'summary.json'}. Raw answers under {OUT}/<model>/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
