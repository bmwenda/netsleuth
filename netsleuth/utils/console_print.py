from rich.console import Console


def console_success(message: str) -> None:
    console = Console()
    console.print(message, style='bold green')
