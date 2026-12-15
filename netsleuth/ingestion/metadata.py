from collections import Counter
import csv
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from rich.console import Console
from scapy.all import PcapReader


class Metadata():
    PACKET_SIZES_OUTFILE = './tmp/packet_sizes.csv'
    TOP_K_SERVERS = 5
    TOP_K_PORTS = 10
    SUMMARY_OUTPUT_FILE = './tmp/summary.txt'

    def __init__(self, args={}) -> None:
        self.capture = args['<capture.pcap>']
        self.args = args

    def pcap_summary(self) -> str:
        summary = f"""
        Number of packets:  {self.total_packets():,}
        {self.protocol_distribution()}
        {self.busiest_ips()}
        {self.busiest_ports()}
        Packet sizes over duration: {self.packet_sizes()}
        """

        if self.args['-o']:
            out_file = self.args['FILE'] or self.SUMMARY_OUTPUT_FILE
            with open(out_file, 'w', encoding='utf-8') as f:
                f.write(summary.rstrip())

        return summary

    def total_packets(self) -> int:
        total = 0
        with PcapReader(self.capture) as packets:
            for _ in packets:
                total += 1
        return total

    def packet_sizes(self) -> str:
        rows = []
        with PcapReader(self.capture) as packets:
            for pkt in packets:
                time_stamp = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc)
                rows.append((time_stamp.isoformat(), len(pkt)))

        outfile = Path(self.PACKET_SIZES_OUTFILE)
        outfile.parent.mkdir(parents=True, exist_ok=True)

        with open(self.PACKET_SIZES_OUTFILE, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['timestamp_utc', 'size_bytes'])
            writer.writerows(rows)

        return f"saved in {self.PACKET_SIZES_OUTFILE}"

    def protocol_distribution(self) -> str:
        protocols: Counter[str] = Counter()
        total_ip = 0
        result = ''

        with PcapReader(self.capture) as packets:
            for pkt in packets:
                if not pkt.haslayer('IP'):
                    continue

                total_ip += 1

                if pkt.haslayer('TCP'):
                    protocols['TCP'] += 1
                elif pkt.haslayer('UDP'):
                    protocols['UDP'] += 1
                elif pkt.haslayer('ICMP'):
                    protocols['ICMP'] += 1
                else:
                    protocols['other'] += 1

        formatted_lines = []
        formatted_lines.append("Protocol distribution (IP only):")

        for proto in protocols.keys():
            total = protocols.get(proto, 0)
            if total_ip > 0:
                percent = (total / total_ip) * 100
            else:
                percent = 0.0

            formatted_lines.append(f"\t\t{proto}: {total:,} ({percent:5.2f}%)")
        formatted_lines.append(f"\t\tTotal IP packets: {total_ip:,}")
        result = "\n".join(formatted_lines)

        return result

    def busiest_ips(self) -> str:
        src: Counter[str] = Counter()
        dest: Counter[str] = Counter()

        with PcapReader(self.capture) as packets:
            for pkt in packets:
                if not pkt.haslayer('IP'): continue

                src[pkt['IP'].src] += 1
                dest[pkt['IP'].dst] += 1

        formatted_lines = []
        formatted_lines.append(f"Top {self.TOP_K_SERVERS} Source IPs (busiest senders)")

        for ip, total in self._top_k_SERVERS(src):
            formatted_lines.append(f"\t\t{ip:>15}  {total:7,d}")

        formatted_lines.append(f"\tTop {self.TOP_K_SERVERS} Source IPs (busiest receivers)")

        for ip, total in self._top_k_SERVERS(dest):
            formatted_lines.append(f"\t\t{ip:>15}  {total:7,d}")

        return "\n".join(formatted_lines)

    def busiest_ports(self) -> str:
        dst_ports: Counter[str] = Counter()
        result = []
        with PcapReader(self.capture) as packets:
            for pkt in packets:
                if pkt.haslayer('TCP'):
                    dst_ports[pkt['TCP'].dport] += 1
                elif pkt.haslayer('UDP'):
                    dst_ports[pkt['UDP'].dport] += 1

        result.append(f"Top {self.TOP_K_PORTS} destination ports")

        for port, count in dst_ports.most_common(self.TOP_K_PORTS):
            result.append(f"\t\t{port:>5}  {count:7,d}")

        return "\n".join(result)


    def _top_k_SERVERS(self, counter: Dict[str, int]) -> list[tuple[str, int]]:
        return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:self.TOP_K_SERVERS]
