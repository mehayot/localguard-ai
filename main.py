import argparse

import pandas as pd
import ollama
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

DEFAULT_DATASET_PATH = "./data/sample.csv"
DEFAULT_MODEL = "llama3.2:3b"
DEFAULT_SAMPLE_SIZE = None


def parse_args():
    parser = argparse.ArgumentParser(
        description="LocalGuard AI - Multi-Agent Network Intrusion Detection System"
    )
    parser.add_argument(
        "--dataset",
        type=str,
        default=DEFAULT_DATASET_PATH,
        help=f"Path to the network flow CSV dataset (default: {DEFAULT_DATASET_PATH})",
    )
    parser.add_argument(
        "--sample-size",
        type=int,
        default=DEFAULT_SAMPLE_SIZE,
        help="Number of rows to read from the dataset (default: all rows)",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=DEFAULT_MODEL,
        help=f"Ollama model used by the analyzer agent (default: {DEFAULT_MODEL})",
    )
    return parser.parse_args()


def detector_agent(df):
    console.print(Panel("[bold cyan]AGENT 1: DETECTOR[/bold cyan]"))
    suspicious = []
    for _, row in df.iterrows():
        if str(row.get("Label","")).strip().upper() != "BENIGN":
            suspicious.append({
                "protocol": row.get("Protocol", "N/A"),
                "flow_duration": row.get("Flow Duration", "N/A"),
                "fwd_packets": row.get("Total Fwd Packets", "N/A"),
                "bwd_packets": row.get("Total Backward Packets", "N/A"),
                "label": row.get("Label", "Unknown"),
            })
    console.print(f"[green]Detected {len(suspicious)} suspicious flows[/green]")
    return suspicious[:10]

def analyzer_agent(flows, model=DEFAULT_MODEL):
    console.print(Panel("[bold yellow]AGENT 2: ANALYZER[/bold yellow]"))
    for i, flow in enumerate(flows):
        console.print(f"[yellow]Analyzing {i+1}/{len(flows)}...[/yellow]")
        prompt = f"""Cybersecurity expert: analyze this network flow.
Label: {flow['label']}
Protocol: {flow['protocol']}
Fwd Packets: {flow['fwd_packets']}
Bwd Packets: {flow['bwd_packets']}
What attack? Why suspicious? Severity LOW/MEDIUM/HIGH/CRITICAL? Max 3 sentences."""
        try:
            r = ollama.chat(model=model, messages=[{"role": "user", "content": prompt}])
            flow["analysis"] = r["message"]["content"]
        except Exception as e:
            flow["analysis"] = str(e)
    return flows

def responder_agent(flows):
    console.print(Panel("[bold red]AGENT 3: RESPONDER[/bold red]"))
    for flow in flows:
        l = str(flow.get("label", "")).upper()
        if "DDOS" in l or "DOS" in l:
            flow["action"] = "Block IP + Rate limit + Alert SOC"
        elif "PORTSCAN" in l:
            flow["action"] = "Monitor IP + Check firewall"
        elif "INFILTRATION" in l:
            flow["action"] = "Isolate endpoint + Incident response"
        else:
            flow["action"] = "Log and monitor"
    return flows

def main():
    args = parse_args()
    console.print(Panel("[bold white]LocalGuard AI - AMD Hackathon 2026[/bold white]", style="blue"))
    try:
        df = pd.read_csv(args.dataset, nrows=args.sample_size)
        df.columns = df.columns.str.strip()
        console.print(f"[green]Loaded {len(df)} rows[/green]")
        console.print(f"[dim]Labels found: {list(df['Label'].unique())}[/dim]")
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        return
    s = detector_agent(df)
    if not s:
        console.print("[yellow]No threats in sample. Try increasing --sample-size.[/yellow]")
        return
    a = analyzer_agent(s, model=args.model)
    f = responder_agent(a)
    t = Table(show_lines=True, header_style="bold magenta")
    t.add_column("#", width=3)
    t.add_column("Attack", width=25)
    t.add_column("Analysis", width=60)
    t.add_column("Action", width=30)
    for i, flow in enumerate(f):
        t.add_row(str(i+1), str(flow.get("label","")), str(flow.get("analysis",""))[:250], str(flow.get("action","")))
    console.print(t)
    console.print("[bold green]LocalGuard AI scan complete. Powered by AMD + Ollama[/bold green]")

if __name__ == "__main__":
    main()
