"""
Usage:
    netsleuth info <capture.pcap> [-o FILE]
    netsleuth detect tcp_flags <capture.pcap>
    netsleuth detect pkt_sizes <capture.pcap>
    netsleuth detect rpt_conns <capture.pcap>
    netsleuth detect busy_ips <capture.pcap>
    netsleuth detect botnet <capture.pcap>
    netsleuth analyse payload <capture.pcap>
    netsleuth analyse dns <capture.pcap>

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
    analyse dns         Read dns data for any suspicious activity
    -o                  Output file [default: tmp/summary.txt]
    -h --help           Show this screen
    --version           Show version
"""
# TODO: Use a config file (YAML) for defaults
TCP_SCAN_LOG = 'tmp/reports/suspicious_tcp_flags.log'
UNUSUAL_PKT_SIZES_LOG = 'tmp/reports/unusual_packet_sizes.log'
REPEATED_CONNS_LOG = 'tmp/reports/repeated_connections.log'
BOTNET_LOG = 'tmp/reports/botnet.log'
BUSY_IP_LOG = 'tmp/reports/busy_ips.log'
PAYLOAD_LOG = 'tmp/reports/payload_analysis.log'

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
from netsleuth.utils.pcap_reader import read_packets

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
    elif args['dns']:
        return dns_analyse(args)

def info(args: Dict) -> None:
    with console.status(f"[bold cyan] retrieving metadata...[/]", spinner='dots'):
        summary = Metadata(args).pcap_summary()
    console_success(summary)

def tcp_scan(args: Dict) -> None:
    with console.status(f"[bold cyan] scanning tcp flags...[/]", spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        summary = Detector(packets).tcp_flags_scan(TCP_SCAN_LOG)
    console_success(summary)

def pkt_sizes_scan(args: Dict) -> None:
    with console.status(f"[bold cyan] scanning packet sizes...[/]", spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        summary = Detector(packets).unusual_pkt_sizes(UNUSUAL_PKT_SIZES_LOG)
    console_success(summary)

def rpt_conns_scan(args: Dict) -> None:
    with console.status(f"[bold cyan] scanning for repeated connections...[/]", spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        summary = Detector(packets).repeated_connections(REPEATED_CONNS_LOG)
    console_success(summary)

def busy_ips_scan(args: Dict) -> None:
    with console.status(f"[bold cyan] scanning for busy IPs...[/]", spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        summary = Detector(packets).busy_ips(BUSY_IP_LOG)
    console_success(summary)

def botnet_scan(args: Dict) -> None:
    with console.status(f"[bold cyan] scanning for potential botnets...[/]", spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        summary = Detector(packets).botnet(BOTNET_LOG)
    console_success(summary)

def payload_analyse(args: Dict) -> None:
    with console.status(f"[bold cyan] reading payload...[/]", spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        summary = Analyser(packets).payload_analyser(PAYLOAD_LOG)
    console_success(summary)

def dns_analyse(args: Dict) -> None:
    with console.status(f"[bold cyan] analysing dns data...[/]", spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        summary = Analyser(packets).dns_analyser()
    console_success(summary)

def validate_file(file):
    path = Path(file).expanduser()

    if path.suffix.lower() != '.pcap':
        console.print(f"Use a pcap file: {path}", style='bold red')
        raise SystemExit(2)

    if not path.exists():
        console.print(f"File not found: {path}", style='bold red')
        raise SystemExit(2)
