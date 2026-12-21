from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet

from netsleuth.reporters.reporter import Reporter
from netsleuth.utils.helpers import decode_payload
from netsleuth.utils.iso_timestamp import iso_ts_from_packet


class Metadata:
    """Compute capture metadata and export packet level reports."""

    PACKET_SIZES_OUTFILE = './tmp/reports/packet_sizes.csv'
    TOP_K_SERVERS = 5
    TOP_K_PORTS = 10

    def __init__(self, packets: Iterable[Packet]) -> None:
        self.packets = list(packets)

    def pcap_summary(self, output_file: str | None = None) -> str:
        """Build a capture summary and optionally write it as text."""
        summary = f"""
        Number of packets:  {self.total_packets():,}
        {self.protocol_distribution()}
        {self.busiest_ips()}
        {self.busiest_ports()}
        Packet sizes over duration: {self.packet_sizes(self.PACKET_SIZES_OUTFILE)}
        """

        if output_file is not None:
            output_path = Path(output_file)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(summary.rstrip(), encoding='utf-8')

        return summary

    def export_pcap_details(self, outfile: str) -> None:
        """Write IPv4 packet details to ``outfile`` as CSV."""
        headers = (
            'timestamp',
            'idx',
            'protocol',
            'src_ip',
            'dst_ip',
            'size',
            'payload_text',
        )
        rows = []

        for idx, packet in enumerate(self.packets, start=1):
            if not packet.haslayer(IP):
                continue

            timestamp = iso_ts_from_packet(packet)
            size = len(packet)
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            protocol = (
                'TCP'
                if packet.haslayer(TCP)
                else 'UDP'
                if packet.haslayer(UDP)
                else 'Other'
            )
            payload_text = ''

            if packet.haslayer(TCP) or packet.haslayer(UDP):
                transp_layer = packet[TCP] if packet.haslayer(TCP) else packet[UDP]
                payload = bytes(transp_layer.payload)

                if payload:
                    try:
                        decoded = decode_payload(payload)
                        payload_text = decoded.replace('\x00', '')
                    except Exception:
                        payload_text = 'Undecodable Payload'

            rows.append((timestamp, idx, protocol, src_ip, dst_ip, size, payload_text))

        Reporter(outfile).to_csv(headers, rows)

    def total_packets(self) -> int:
        """Return the number of packets stored by this instance."""
        return len(self.packets)

    def packet_sizes(self, out_file: str) -> str:
        """Export every packet's timestamp and byte size as CSV.

        Returns a message naming the output file.
        """
        rows = []

        for pkt in self.packets:
            time_stamp = iso_ts_from_packet(pkt)
            rows.append((time_stamp, len(pkt)))

        headers = ('timestamp_utc', 'size_bytes')

        Reporter(out_file).to_csv(headers, rows)

        return f'saved in {out_file}'

    def protocol_distribution(self) -> str:
        """Return counts and percentages for IP, TCP, UDP, ICMP, and other IP traffic."""
        protocols: Counter[str] = Counter()
        total_ip = 0
        result = ''

        for pkt in self.packets:
            if not pkt.haslayer(IP):
                continue

            total_ip += 1

            if pkt.haslayer(TCP):
                protocols['TCP'] += 1
            elif pkt.haslayer(UDP):
                protocols['UDP'] += 1
            elif pkt.haslayer(ICMP):
                protocols['ICMP'] += 1
            else:
                protocols['other'] += 1

        formatted_lines = []
        formatted_lines.append('Protocol distribution (IP only):')

        for proto in protocols:
            total = protocols.get(proto, 0)
            if total_ip > 0:
                percent = (total / total_ip) * 100
            else:
                percent = 0.0

            formatted_lines.append(f'\t\t{proto}: {total:,} ({percent:5.2f}%)')
        formatted_lines.append(f'\t\tTotal IP packets: {total_ip:,}')
        result = '\n'.join(formatted_lines)

        return result

    def busiest_ips(self) -> str:
        """Return the top source and destination IPv4 addresses by packet count."""
        src: Counter[str] = Counter()
        dest: Counter[str] = Counter()

        for pkt in self.packets:
            if not pkt.haslayer(IP):
                continue

            src[pkt[IP].src] += 1
            dest[pkt[IP].dst] += 1

        formatted_lines = []
        formatted_lines.append(f'Top {self.TOP_K_SERVERS} Source IPs (busiest senders)')

        for ip, total in self._top_k_SERVERS(src):
            formatted_lines.append(f'\t\t{ip:>15}  {total:7,d}')

        formatted_lines.append(
            f'\tTop {self.TOP_K_SERVERS} Source IPs (busiest receivers)'
        )

        for ip, total in self._top_k_SERVERS(dest):
            formatted_lines.append(f'\t\t{ip:>15}  {total:7,d}')

        return '\n'.join(formatted_lines)

    def busiest_ports(self) -> str:
        """Return the most common TCP and UDP destination ports."""
        dst_ports: Counter[str] = Counter()
        result = []

        for pkt in self.packets:
            if pkt.haslayer(TCP):
                dst_ports[pkt[TCP].dport] += 1
            elif pkt.haslayer(UDP):
                dst_ports[pkt[UDP].dport] += 1

        result.append(f'Top {self.TOP_K_PORTS} destination ports')

        for port, count in dst_ports.most_common(self.TOP_K_PORTS):
            result.append(f'\t\t{port:>5}  {count:7,d}')

        return '\n'.join(result)

    def _top_k_SERVERS(self, counter: dict[str, int]) -> list[tuple[str, int]]:
        """Return up to ``TOP_K_SERVERS`` entries by count, then key."""
        return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[
            : self.TOP_K_SERVERS
        ]
