# LocalGuard AI

Multi-Agent Network Intrusion Detection System — AMD Hackathon 2026

## Problem

SOC analysts face 1000+ alerts daily. 90% are false positives. Critical threats get missed.

## Solution

3 AI agents running locally on AMD GPU — no cloud, no data leaks:

- **Agent 1 Detector**: scans network traffic, finds suspicious flows
- **Agent 2 Analyzer**: LLM explains WHY it is an attack (powered by Ollama)
- **Agent 3 Responder**: recommends remediation actions instantly

## Architecture

```
                 ┌────────────────────┐
   CSV dataset → │  AGENT 1: DETECTOR │  → flags non-BENIGN flows
                 └─────────┬──────────┘
                           │ suspicious flows
                           ▼
                 ┌────────────────────┐
                 │ AGENT 2: ANALYZER  │  → local LLM (Ollama) explains
                 │  (Ollama / LLM)    │    attack type + severity
                 └─────────┬──────────┘
                           │ analyzed flows
                           ▼
                 ┌────────────────────┐
                 │ AGENT 3: RESPONDER │  → maps label to a
                 └─────────┬──────────┘    remediation action
                           │
                           ▼
                  Rich console report
```

## Tech Stack

- Python, Ollama, llama3.2:3b
- AMD GPU local inference
- CICIDS2017 dataset

## Quick Start

Requires Python 3.9+ and [Ollama](https://ollama.com) installed locally.

```bash
# 1. Clone
git clone https://github.com/mehayot/localguard-ai.git
cd localguard-ai

# 2. Install dependencies
pip install -r requirements.txt

# 3. Pull the local model used by the analyzer agent
ollama pull llama3.2:3b

# 4. Run against the bundled sample dataset (no real dataset needed)
python main.py --dataset ./data/sample.csv
```

### CLI options

```
python main.py --dataset ./data/sample.csv --sample-size 50 --model llama3.2:3b
```

| Flag | Default | Description |
|---|---|---|
| `--dataset` | `./data/sample.csv` | Path to the network flow CSV |
| `--sample-size` | all rows | Number of rows to read from the dataset |
| `--model` | `llama3.2:3b` | Ollama model used by the analyzer agent |
| `--log-level` | `INFO` | Logging verbosity (`DEBUG`/`INFO`/`WARNING`/`ERROR`) |

## Sample Data

This repo ships a small synthetic CSV at `data/sample.csv` (~85 rows) that mirrors the
CICIDS2017 column schema (`Protocol`, `Flow Duration`, `Total Fwd Packets`,
`Total Backward Packets`, `Label`) with a mix of `BENIGN`, `DDoS`, `PortScan`, and
`Infiltration` labels, so the project runs out of the box without the real dataset.

To run against the full dataset, download **CICIDS2017** from the Canadian Institute
for Cybersecurity: https://www.unb.ca/cic/datasets/ids-2017.html, then point `--dataset`
at the downloaded CSV.

## Limitations / Future Work

- Trained/tested against a CICIDS2017 subset only — not validated on live production traffic.
- Not production-hardened: no authentication, rate limiting, or persistence layer around the pipeline.
- No real-time packet capture yet — the detector reads pre-labeled flow CSVs rather than sniffing live traffic (e.g. via `scapy`/`pyshark`).
- Analyzer depends on a locally running Ollama instance; no fallback if Ollama is unreachable beyond the built-in retry.
- Responder actions are recommendations printed to console — no integration with firewalls, SIEMs, or SOAR platforms yet.

## Hackathon

AMD Developer Hackathon 2026 — Security Track

## License

MIT — see [LICENSE](LICENSE).
