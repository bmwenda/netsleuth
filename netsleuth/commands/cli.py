"""
Usage:
    netsleuth pcap summary <capture.pcap> [-o FILE | --output FILE]
    netsleuth pcap details <capture.pcap> [-o FILE | --output FILE]
    netsleuth detect tcp-flags <capture.pcap>
    netsleuth detect packet-sizes <capture.pcap>
    netsleuth detect repeated-connections <capture.pcap>
    netsleuth detect busy-ips <capture.pcap>
    netsleuth detect botnet <capture.pcap>
    netsleuth detect vendors <capture.pcap>
    netsleuth analyse payload <capture.pcap>
    netsleuth analyse dns queries <capture.pcap>
    netsleuth analyse dns volume <capture.pcap>
    netsleuth analyse dns ttl <capture.pcap>
    netsleuth analyse dns nxdomain <capture.pcap>
    netsleuth analyse dns query-names <capture.pcap>
    netsleuth analyse dns uncommon-tlds <capture.pcap>
    netsleuth analyse dns correlate <capture.pcap>
    netsleuth analyse dns resolvers <capture.pcap>
    netsleuth analyse dns flux <capture.pcap>

    netsleuth --version
    netsleuth ( -h | --help)

Options:
    pcap summary                   Print packet counts, protocols, IPs, ports, and sizes as text
    pcap details                   Export per-packet details as CSV (default: tmp/reports/pcap_details.csv)
    detect tcp-flags               Find suspicious TCP SYN/FIN flags
    detect packet-sizes            Find packets outside the configured size range
    detect repeated-connections    Find repeated TCP connection attempts
    detect busy-ips                Find IPs with high TCP traffic volume
    detect botnet                  Find possible coordinated traffic across source IPs
    detect vendors                 Identify hardware vendors from packet MAC addresses
    analyse payload                Decode and report transport-layer payloads
    analyse dns queries            Report DNS queries and responses
    analyse dns volume             Find source IPs exceeding the DNS query-volume threshold
    analyse dns ttl                Find DNS responses with short TTL values
    analyse dns nxdomain           Find DNS responses with NXDOMAIN status
    analyse dns query-names        Find DNS queries with unusually long names
    analyse dns uncommon-tlds      Find DNS requests using uncommon top-level domains
    analyse dns correlate          Correlate DNS response addresses with captured traffic
    analyse dns resolvers          Identify DNS resolvers used in the capture
    analyse dns flux               Find domains with possible fast-flux behavior
    -o FILE, --output=FILE         Write the summary text or CSV details to FILE
    -h --help                      Show this screen
    --version                      Show version

Output:
    Results go to stdout; progress and CLI errors go to stderr.
    Invalid usage or input paths exit 2; file and CSV output failures exit 1.

Examples:
    netsleuth pcap summary capture.pcap
    netsleuth pcap summary capture.pcap --output reports/summary.txt
    netsleuth pcap details capture.pcap -o reports/packet-details.csv
    netsleuth detect tcp-flags capture.pcap
    netsleuth analyse dns query-names capture.pcap
"""

# TODO
"""
- [x] Coding style improvements
"""

import csv
from pathlib import Path

from docopt import docopt
from pyfiglet import Figlet
from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text

from netsleuth.analysers.analyser import Analyser
from netsleuth.detectors.detector import Detector
from netsleuth.ingestion.metadata import Metadata
from netsleuth.utils.console_print import console_error, console_info, console_success
from netsleuth.utils.logger import log
from netsleuth.utils.pcap_reader import read_packets

# TODO: Use a config file (YAML) for defaults
PCAP_DETAILS_OUTFILE = 'tmp/reports/pcap_details.csv'
TCP_SCAN_LOG = 'tmp/reports/suspicious_tcp_flags.csv'
UNUSUAL_PKT_SIZES_LOG = 'tmp/reports/unusual_packet_sizes.log'
REPEATED_CONNS_LOG = 'tmp/reports/repeated_connections.log'
BOTNET_LOG = 'tmp/reports/botnet.log'
BUSY_IP_LOG = 'tmp/reports/busy_ips.log'
HARDWARE_LOG_FILE = 'tmp/reports/hardware.log'
PAYLOAD_LOG = 'tmp/reports/payload_analysis.log'
DNS_QUERIES_LOG = 'tmp/reports/dns_queries.log'
DNS_VOLUME_LOG = 'tmp/reports/dns_traffic_volume.log'
DNS_TTL_LOG = 'tmp/reports/dns_ttl.log'
DNS_NX_DOMAIN_LOG = 'tmp/reports/dns_nx_domain.log'
DNS_LARGE_QRY_NAMES_LOG = 'tmp/reports/dns_large_qry_names.log'
DNS_CORRELATION_LOG = 'tmp/reports/dns_correlation.log'
DNS_SERVERS_LOG = 'tmp/reports/dns_resolvers.log'
DNS_FLUX_LOG = 'tmp/reports/dns_flux.log'

console = Console(stderr=True)


def main() -> None:
    args = docopt(__doc__, version='Netsleuth 0.1.0')
    if console.is_terminal:
        banner = Text(
            Figlet(font='ansi_shadow').renderText('Netsleuth'),
            style='bold bright_green',
        )
        tagline = Text('A network analyser', style='bold bright_cyan')
        content = Group(Align.center(banner), Align.center(tagline))
        console.print(Panel.fit(content, border_style='bright_cyan', padding=(1, 2)))

    try:
        dispatch(args)
    except (OSError, csv.Error) as error:
        console_error(f'Output or file operation failed: {error}')
        raise SystemExit(1) from None


def dispatch(args: dict) -> None:
    capture_file = validate_file(args['<capture.pcap>'])
    args['<capture.pcap>'] = str(capture_file)

    if args['pcap'] and args['summary']:
        return pcap_summary(args)
    elif args['pcap'] and args['details']:
        return pcap_details_export(args)
    elif args['tcp-flags']:
        return tcp_flags_scan(args)
    elif args['packet-sizes']:
        return packet_sizes_scan(args)
    elif args['repeated-connections']:
        return repeated_connections_scan(args)
    elif args['busy-ips']:
        return busy_ips_scan(args)
    elif args['botnet']:
        return botnet_scan(args)
    elif args['vendors']:
        return vendors_scan(args)
    elif args['payload']:
        return payload_analyse(args)
    elif args['dns'] and args['queries']:
        return dns_queries(args)
    elif args['dns'] and args['volume']:
        return dns_traffic_analysis(args)
    elif args['dns'] and args['ttl']:
        return dns_ttl_analysis(args)
    elif args['dns'] and args['nxdomain']:
        return dns_nxdomain_analysis(args)
    elif args['dns'] and args['query-names']:
        return dns_query_names_analysis(args)
    elif args['dns'] and args['uncommon-tlds']:
        return dns_uncommon_tlds_analysis(args)
    elif args['dns'] and args['correlate']:
        return dns_req_resp_correlation(args)
    elif args['dns'] and args['resolvers']:
        return dns_resolvers_scan(args)
    elif args['dns'] and args['flux']:
        return dns_flux_analysis(args)


def pcap_summary(args: dict[str, str]) -> None:
    with console.status('[bold cyan] retrieving metadata...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        output_file = args.get('-o') or args.get('--output')
        summary = Metadata(packets).pcap_summary(output_file)
    console_success(summary)


def pcap_details_export(args: dict[str, str]) -> None:
    with console.status('[bold cyan] exporting pcap details...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        output_file = args.get('-o') or args.get('--output') or PCAP_DETAILS_OUTFILE
        Metadata(packets).export_pcap_details(output_file)

    console_success(f'pcap details exported to {output_file} (CSV)')


def tcp_flags_scan(args: dict[str, str]) -> None:
    with console.status('[bold cyan] scanning tcp flags...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        suspicious_flags = Detector(packets).tcp_flags_scan(TCP_SCAN_LOG)

    summary = (
        f'Total packets with suspicious TCP flags detected: {suspicious_flags:,}\n'
    )
    summary += f'See log in {TCP_SCAN_LOG} for analysis' if suspicious_flags else ''
    console_success(summary)


def packet_sizes_scan(args: dict[str, str]) -> None:
    with console.status('[bold cyan] detecting packet sizes...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        unusual_sizes = Detector(packets).unusual_pkt_sizes(UNUSUAL_PKT_SIZES_LOG)

    summary = f'Total packet sizes outside threshold: {unusual_sizes:,}\n'
    summary += (
        f'See log in {UNUSUAL_PKT_SIZES_LOG} for analysis' if unusual_sizes > 0 else ''
    )
    console_success(summary)


def repeated_connections_scan(args: dict[str, str]) -> None:
    with console.status(
        '[bold cyan] detecting repeated connections...[/]', spinner='dots'
    ):
        packets = read_packets(args['<capture.pcap>'])
        conns = Detector(packets).repeated_connections(REPEATED_CONNS_LOG)

    summary = f'Total repeated connection attempts above threshold: {conns}'
    summary += f'\nSee log in {REPEATED_CONNS_LOG} for analysis' if conns > 0 else ''
    console_success(summary)


def busy_ips_scan(args: dict[str, str]) -> None:
    with console.status('[bold cyan] detecting busy IPs...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        busy_ips = Detector(packets).busy_ips(BUSY_IP_LOG)
    summary = f'Analysis completed, found {busy_ips} busy IPs within timespan '
    summary += f'\nSee log in {BUSY_IP_LOG} for analysis' if busy_ips > 0 else ''
    console_success(summary)


def botnet_scan(args: dict[str, str]) -> None:
    with console.status(
        '[bold cyan] detecting potential botnets...[/]', spinner='dots'
    ):
        packets = read_packets(args['<capture.pcap>'])
        suspicious_ports = Detector(packets).botnet(BOTNET_LOG)

    summary = f'Analysis completed, found {suspicious_ports} ports with potential coordinated traffic'
    summary += f'\nSee log in {BOTNET_LOG} for analysis' if suspicious_ports > 0 else ''
    console_success(summary)


def vendors_scan(args: dict[str, str]) -> None:
    with console.status('[bold cyan] detecting network hardware...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        result = Detector(packets).hardware(HARDWARE_LOG_FILE)

    for mac, vendor in result:
        msg = f'MAC Address: {mac}  Vendor: {vendor}'
        console_info(msg)


def payload_analyse(args: dict[str, str]) -> None:
    with console.status('[bold cyan] analysing packet payloads...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        result = Analyser(packets).payload_analyser(PAYLOAD_LOG)

    summary = (
        f'Analysis summary: \n'
        f'Total packets: {result["total_packets"]:,}, with payload: {result["with_payload"]:,} \n'
        f'See log in {PAYLOAD_LOG} for decoded contents'
    )
    console_success(summary)


def dns_queries(args: dict[str, str]) -> None:
    with console.status('[bold cyan] analysing DNS queries...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        result = Analyser(packets).dns_queries(DNS_QUERIES_LOG)

    summary = f'Found {result["queries"]} DNS queries and {result["responses"]} DNS responses\n'
    summary += f'See {DNS_QUERIES_LOG} for details' if result['queries'] > 0 else ''
    console_success(summary)


def dns_traffic_analysis(args: dict[str, str]) -> None:
    with console.status(
        '[bold cyan] analysing DNS traffic volume...[/]', spinner='dots'
    ):
        packets = read_packets(args['<capture.pcap>'])
        result = Analyser(packets).dns_traffic_volume(DNS_VOLUME_LOG)

    suspicious_count = result[0]
    dns_queries = result[1]

    summary = (
        f'Found {sum(dns_queries.values())} DNS queries. '
        f'Source IPs: {len(dns_queries)}\n'
        f'{suspicious_count} IPs exceed DNS volume threshold\n'
    )

    summary += f'See {DNS_VOLUME_LOG} for details' if suspicious_count > 0 else ''
    console_success(summary)


def dns_ttl_analysis(args: dict[str, str]) -> None:
    with console.status('[bold cyan] analysing DNS traffic ttl...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        found = Analyser(packets).dns_ttl(DNS_TTL_LOG)

    summary = f'Found {found} DNS responses with short TTL\n'
    summary += f'See {DNS_TTL_LOG} for details' if found > 0 else ''
    console_success(summary)


def dns_nxdomain_analysis(args: dict[str, str]) -> None:
    with console.status(
        '[bold cyan] analysing DNS NX domain responses...[/]', spinner='dots'
    ):
        packets = read_packets(args['<capture.pcap>'])
        nxdomain_count = Analyser(packets).dns_nxdomain(DNS_NX_DOMAIN_LOG)

        summary = f'Found {nxdomain_count} DNS NX Domains\n'
        summary += f'See {DNS_NX_DOMAIN_LOG} for details' if nxdomain_count > 0 else ''
    console_success(summary)


def dns_query_names_analysis(args: dict[str, str]) -> None:
    with console.status(
        '[bold cyan] analysing DNS query name sizes...[/]', spinner='dots'
    ):
        packets = read_packets(args['<capture.pcap>'])
        large_names = Analyser(packets).dns_query_names(DNS_LARGE_QRY_NAMES_LOG)

        summary = f'Found {large_names} large query names\n'
        summary += (
            f'See {DNS_LARGE_QRY_NAMES_LOG} for details' if large_names > 0 else ''
        )
    console_success(summary)


def dns_uncommon_tlds_analysis(args: dict[str, str]) -> None:
    with console.status('[bold cyan] analysing TLDs...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        uncommon_tlds = Analyser(packets).dns_uncommon_tlds()

        summary = f'Found {sum(uncommon_tlds.values())} requests with uncommon TLDs\n'
    console_success(summary)

    for tld, count in uncommon_tlds.items():
        msg = f'{tld}: {count}'
        console_info(msg)


def dns_req_resp_correlation(args: dict[str, str]) -> None:
    with console.status('[bold cyan] correlating DNS traffic...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        correlations = Analyser(packets).dns_req_resp_correlation(DNS_CORRELATION_LOG)

    summary = f'Found {correlations} packets that correlate DNS responses with subsequent traffic\n'
    summary += f'See {DNS_CORRELATION_LOG} for details' if correlations > 0 else ''
    console_success(summary)


def dns_resolvers_scan(args: dict[str, str]) -> None:
    with console.status('[bold cyan] analysing DNS resolvers...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        summary = Analyser(packets).dns_resolvers(DNS_SERVERS_LOG)

    console_success(summary)


def dns_flux_analysis(args: dict[str, str]) -> None:
    with console.status('[bold cyan] analysing DNS flux...[/]', spinner='dots'):
        packets = read_packets(args['<capture.pcap>'])
        result = Analyser(packets).dns_flux(DNS_FLUX_LOG)

    if not result:
        console_success('No potential fast flux domains found')
        return

    result.sort(key=lambda r: (-r['unique_ips_in_window'], r['domain']))

    for flagged in result:
        window_start = flagged['window_start']
        window_end = flagged['window_end']
        ttl_info = (
            f' median_TTL={flagged["median_ttl"]}'
            if flagged['median_ttl'] is not None
            else ''
        )
        window_duration = (
            int(window_end - window_start)
            if window_start is not None and window_end is not None
            else 'window'
        )
        msg = (
            f'Potential fast flux: {flagged["domain"]}  '
            f'unique_IPs_in_{window_duration}s={flagged["unique_ips_in_window"]}  '
            f'total_unique_ips={flagged["total_unique_ips"]}{ttl_info}'
        )
        log(DNS_FLUX_LOG, msg)

    summary = (
        f'Found {len(result)} potential fast flux domains\n'
        f'See {DNS_FLUX_LOG} for details'
    )

    console_success(summary)


def validate_file(file: str) -> Path:
    path = Path(file).expanduser()

    if path.suffix.lower() != '.pcap':
        console_error(f'Use a pcap file: {path}')
        raise SystemExit(2)

    if not path.exists():
        console_error(f'File not found: {path}')
        raise SystemExit(2)

    if not path.is_file():
        console_error(f'Not a file: {path}')
        raise SystemExit(2)

    return path
