"""
Usage:
    netsleuth info <capture.pcap> [-o FILE]
    netsleuth --version
    netsleuth ( -h | --help)

Options:
    info        Get capture file summary and metadata
    -o          Output file [default: tmp/summary.txt]
    -h --help   Show this screen
    --version   Show version
"""

from docopt import docopt
from pathlib import Path
from pyfiglet import Figlet
from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text
from typing import Any, Dict

from netsleuth.ingestion.metadata import Metadata

def main() -> Any:
    banner = Text(Figlet(font="ansi_shadow").renderText("Netsleuth"), style="bold bright_green")
    tagline = Text("A network analyser", style="bold bright_cyan")
    content = Group(Align.center(banner), Align.center(tagline))
    Console().print(Panel.fit(content, border_style="bright_cyan", padding=(1, 2)))

    args = docopt(__doc__, version='Netsleuth 0.1.0')
    return dispatch(args)

def dispatch(args: Dict) -> None:
    if args['info']:
        return info(args)

def info(args: Dict) -> None:
    capture_file = args['<capture.pcap>']
    path = Path(capture_file).expanduser()
    console = Console()

    if path.suffix.lower() != '.pcap':
        console.print(f"Use a pcap file: {path}", style='bold red')
        raise SystemExit(2)

    if not path.exists():
        console.print(f"File not found: {path}", style='bold red')
        raise SystemExit(2)

    with console.status(f"[bold cyan] retrieving {path.name} metadata...[/]", spinner='dots'):
        return Metadata(capture_file, args).pcap_summary()
