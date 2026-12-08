from rich.console import Console
from rich.table import Table
from src.model import PhishingDetector

console = Console()


def main():
    detector = PhishingDetector()
    console.print("[cyan]Training / loading Phishing Random Forest classifier...[/cyan]")
    metrics = detector.train()
    console.print(
        f"[green]Model Ready[/green] | Accuracy: [bold]{metrics['accuracy']*100:.1f}%[/bold] | "
        f"ROC-AUC: [bold]{metrics['roc_auc']:.3f}[/bold]\n"
    )

    while True:
        url = input("Enter URL to scan (or 'q' to quit): ").strip()
        if url.lower() == "q":
            break
        if not url:
            continue

        result = detector.inspect_url(url)
        color = "bold red" if result["verdict"] == "PHISHING" else "bold green"
        console.print(f"\nVerdict: [{color}]{result['verdict']}[/{color}] (Risk Score: {result['risk_score']}%)")

        if result["reasons"]:
            console.print("[yellow]Risk Indicators:[/yellow]")
            for r in result["reasons"]:
                console.print(f"  - {r}")

        table = Table(title="Extracted Lexical Features")
        table.add_column("Feature", style="cyan")
        table.add_column("Value", style="white")
        for k, v in result["features"].items():
            table.add_row(k, str(v))
        console.print(table)
        console.print()


if __name__ == "__main__":
    main()
