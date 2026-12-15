"""
Usage:
    netsleuth info <capture.pcap> [-o FILE]
    netsleuth detect tcp_flags <capture.pcap>
    netsleuth detect pkt_sizes <capture.pcap>
    netsleuth detect rpt_conns <capture.pcap>
    netsleuth detect busy_ips <capture.pcap>
    netsleuth detect botnet <capture.pcap>
    netsleuth analyse payload <capture.pcap>

    netsleuth --version
    netsleuth ( -h | --help)

Options:
    info                Get capture file summary and metadata
    detect tcp_flags    Analyse tcp flags
    detect pkt_sizes    Analyse packet sizes for anomalies
    detect rpt_conns    Check for repeated connection attempts
    detect botnet       Check for potential botnet traffic
    detect busy_ips     Detect busiest IPs
    analyse payload     Read payload data for malicious activity
    -o                  Output file [default: tmp/summary.txt]
    -h --help           Show this screen
    --version           Show version
"""

from docopt import docopt
from pathlib import Path
from pyfiglet import Figlet
from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text
from typing import Any, Dict

from netsleuth.analysers.analyser import Analyser
from netsleuth.detectors.detector import Detector
from netsleuth.ingestion.metadata import Metadata
from netsleuth.utils.console_print import console_success

console = Console()

def main() -> Any:
    banner = Text(Figlet(font="ansi_shadow").renderText("Netsleuth"), style="bold bright_green")
    tagline = Text("A network analyser", style="bold bright_cyan")
    content = Group(Align.center(banner), Align.center(tagline))
    Console().print(Panel.fit(content, border_style="bright_cyan", padding=(1, 2)))

    args = docopt(__doc__, version='Netsleuth 0.1.0')
    return dispatch(args)

def dispatch(args: Dict) -> None:
    capture_file = args['<capture.pcap>']
    if capture_file:
        validate_file(capture_file)

    if args['info']:
        return info(args)
    elif args['tcp_flags']:
        return tcp_scan(args)
    elif args['pkt_sizes']:
        return pkt_sizes_scan(args)
    elif args['rpt_conns']:
        return rpt_conns_scan(args)
    elif args['busy_ips']:
        return busy_ips_scan(args)
    elif args['botnet']:
        return botnet_scan(args)
    elif args['payload']:
        return payload_analyse(args)

def info(args: Dict) -> None:
    with console.status(f"[bold cyan] retrieving metadata...[/]", spinner='dots'):
        summary = Metadata(args).pcap_summary()
    console_success(summary)

def tcp_scan(args: Dict) -> None:
    with console.status(f"[bold cyan] scanning tcp flags...[/]", spinner='dots'):
        summary = Detector(args).tcp_flags_scan()
    console_success(summary)

def pkt_sizes_scan(args: Dict) -> None:
    with console.status(f"[bold cyan] scanning packet sizes...[/]", spinner='dots'):
        summary = Detector(args).unusual_pkt_sizes()
    console_success(summary)

def rpt_conns_scan(args: Dict) -> None:
    with console.status(f"[bold cyan] scanning for repeated connections...[/]", spinner='dots'):
        summary = Detector(args).repeated_connections()
    console_success(summary)

def busy_ips_scan(args: Dict) -> None:
    with console.status(f"[bold cyan] scanning for busy IPs...[/]", spinner='dots'):
        summary = Detector(args).busy_ips()
    console_success(summary)

def botnet_scan(args: Dict) -> None:
    with console.status(f"[bold cyan] scanning for potential botnets...[/]", spinner='dots'):
        summary = Detector(args).botnet()
    console_success(summary)

def payload_analyse(args: Dict) -> None:
    with console.status(f"[bold cyan] reading payload...[/]", spinner='dots'):
        summary = Analyser(args).payload_analyser()
    console_success(summary)

def validate_file(file):
    path = Path(file).expanduser()

    if path.suffix.lower() != '.pcap':
        console.print(f"Use a pcap file: {path}", style='bold red')
        raise SystemExit(2)

    if not path.exists():
        console.print(f"File not found: {path}", style='bold red')
        raise SystemExit(2)
