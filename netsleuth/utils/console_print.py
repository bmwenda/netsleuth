from rich.console import Console

console = Console()

def console_success(message: str) -> None:
    console.print(message, style='bold green')

def console_info(message: str) -> None:
    console.print(message, style='bold cyan')

def console_error(message: str) -> None:
    console.print(message, style='bold red')
