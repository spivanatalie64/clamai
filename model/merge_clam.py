#!/usr/bin/env python3
"""
Merge the Clam LoRA adapter into its base and export for Ollama.

  python merge_clam.py --adapter ./clam-v1 --out ./clam-merged

Produces a plain safetensors model directory Ollama can import:
  ollama create clam -f Modelfile.clam     (FROM ./clam-merged)

Run this ONLY for an adapter that passed all three evaluation
gates in evaluate_clam.py. The merged model is the Clam model;
the Modelfile's system prompt is the harness contract, not a
substitute for the harness itself.
"""
import argparse

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", default="./clam-v1")
    ap.add_argument("--base", default="Qwen/Qwen2.5-0.5B-Instruct")
    ap.add_argument("--out", default="./clam-merged")
    args = ap.parse_args()

    tok = AutoTokenizer.from_pretrained(args.base)
    base = AutoModelForCausalLM.from_pretrained(args.base, torch_dtype=torch.float32)
    model = PeftModel.from_pretrained(base, args.adapter)
    merged = model.merge_and_unload()
    merged.save_pretrained(args.out, safe_serialization=True)
    tok.save_pretrained(args.out)
    print(f"merged model saved to {args.out}")


if __name__ == "__main__":
    main()
