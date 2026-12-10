# LLM Agent Injection Robustness Evaluator

A compact benchmark and defense-evaluation harness for testing **command-injection and prompt-injection robustness** in LLM agents, inspired by the **Star-AI Lab**'s research on trustworthy and adversarially robust AI systems.

## Overview
- Generates synthetic benign vs. adversarial tool-use prompts (command injection, indirect prompt injection).
- Evaluates a lightweight two-stage defense (static pattern + local LLM verifier) and reports **Attack Success Rate (ASR)** and **False Positive Rate (FPR)**.

## Usage
```bash
pip install -r requirements.txt
python eval_injection.py
```

## Author
Abhyudita Tripathi — B.Tech Chemical Engineering, IIT Kharagpur (2025–2029) | [GitHub](https://github.com/ART001-coder)
