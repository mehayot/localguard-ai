# LocalGuard AI

Multi-Agent Network Intrusion Detection System — AMD Hackathon 2026

## Problem

SOC analysts face 1000+ alerts daily. 90% are false positives. Critical threats get missed.

## Solution

3 AI agents running locally on AMD GPU — no cloud, no data leaks:

- **Agent 1 Detector**: scans network traffic, finds suspicious flows
- **Agent 2 Analyzer**: LLM explains WHY it is an attack (powered by Ollama)
- **Agent 3 Responder**: recommends remediation actions instantly

## Tech Stack

- Python, Ollama, llama3.2:3b
- AMD GPU local inference
- CICIDS2017 dataset

## How to Run

```bash
pip install pandas ollama rich
python main.py
```

## Hackathon

AMD Developer Hackathon 2026 — Security Track
