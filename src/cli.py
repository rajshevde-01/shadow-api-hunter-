#!/usr/bin/env python3
import argparse
import sys
import yaml
from src.core import ShadowAnalyzer
from src.reporter import generate_report
from rich.console import Console

console = Console()

def main():
    parser = argparse.ArgumentParser(description='Shadow API & PII Hunter')
    parser.add_argument('--logs', required=True, help='Path to access log file')
    parser.add_argument('--config', default='config.example.yaml', help='Path to config file')
    parser.add_argument('--format', choices=['json', 'clf'], default='clf', help='Log format')
    args = parser.parse_args()

    try:
        with open(args.config, 'r') as f:
            config = yaml.safe_load(f)

        analyzer = ShadowAnalyzer(config)
        console.print("[bold blue][*][/bold blue] Analyzing logs...")
        
        results = analyzer.process_file(args.logs, args.format)
        
        report_path = generate_report(results)
        console.print(f"[bold green][+][/bold green] Analysis complete. Report: {report_path}")

    except Exception as e:
        console.print(f"[bold red][!] Error:[/bold red] {str(e)}")
        sys.exit(1)

if __name__ == '__main__':
    main()