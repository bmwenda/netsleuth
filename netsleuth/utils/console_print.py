from rich.console import Console

console = Console()
error_console = Console(stderr=True)

def console_success(message: str) -> None:
    console.print(message, style='bold green')

def console_info(message: str) -> None:
    console.print(message, style='bold cyan')

def console_error(message: str) -> None:
    error_console.print(message, style='bold red')
