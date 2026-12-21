from collections import defaultdict
from collections.abc import Iterator

import manuf
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Packet

from netsleuth.utils.iso_timestamp import iso_ts_from_packet
from netsleuth.utils.logger import log


class Detector:
    """Detect selected traffic patterns in a packet iterator."""

    def __init__(self, packets: Iterator[Packet]) -> None:
        self.packets = packets

    def tcp_flags_scan(self, tcp_scan_log_file: str) -> int:
        """Log TCP packets with SYN or FIN set without ACK, and return their count."""
        suspicious_flags = 0
        for i, packet in enumerate(self.packets, start=1):
            if packet.haslayer(TCP):
                flags = packet[TCP].flags

                if flags & 0x02 and not flags & 0x10: # SYN only
                    time_stamp = iso_ts_from_packet(packet)
                    msg = (
                        f'[{time_stamp}] frame={i} SYN without ACK: {packet.summary()}'
                    )
                    log(tcp_scan_log_file, msg)
                    suspicious_flags += 1
                elif flags & 0x01 and not flags & 0x10: # FIN only
                    time_stamp = iso_ts_from_packet(packet)
                    msg = (
                        f'[{time_stamp}] frame={i} FIN without ACK: {packet.summary()}'
                    )
                    log(tcp_scan_log_file, msg)
                    suspicious_flags += 1

        return suspicious_flags

    def unusual_pkt_sizes(
        self, unusual_pkt_sizes_log_file: str, min_bytes=40, max_bytes=1500
    ) -> int:
        """Log packets smaller than ``min_bytes`` or larger than ``max_bytes``.

        Returns the number of packets outside the bounds.
        """
        unusual_sizes = 0

        for i, packet in enumerate(self.packets, start=1):
            size = len(packet)
            if size > max_bytes or size < min_bytes:
                time_stamp = iso_ts_from_packet(packet)
                msg = (
                    f'[{time_stamp}] frame={i} '
                    f'Unusual packet size: {size} bytes, Summary: {packet.summary()}'
                )
                log(unusual_pkt_sizes_log_file, msg)
                unusual_sizes += 1

        return unusual_sizes

    def repeated_connections(
        self, repeated_conns_log_file: str, conns_threshold=10
    ) -> int:
        """Log TCP SYN attempts by source/destination/port above the threshold.

        Returns the number of distinct connection tuples whose SYN-attempt
        count is greater than ``conns_threshold``.
        """
        stats: dict = defaultdict(
            lambda: {
                'count': 0,
                'first_timestamp': None,
                'last_timestamp': None,
                'first_frame': None,
                'last_frame': None,
            }
        )
        repeated_attempts = 0

        # Add a key in stats to track (src_ip, dst_ip, port) and connection attempts
        for i, packet in enumerate(self.packets, start=1):
            if packet.haslayer(IP) and packet.haslayer(TCP):
                flags = packet[TCP].flags
                if not flags & 0x02 or flags & 0x10:
                    continue

                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                dst_port = packet[TCP].dport
                key = (src_ip, dst_ip, dst_port)

                stat = stats[key]
                stat['count'] += 1
                pkt_timestamp = iso_ts_from_packet(packet)

                if stat['first_timestamp'] is None:
                    stat['first_timestamp'] = pkt_timestamp
                    stat['first_frame'] = i
                stat['last_timestamp'] = pkt_timestamp
                stat['last_frame'] = i

        for (src_ip, dst_ip, dst_port), stat in stats.items():
            if stat['count'] > conns_threshold:
                msg = (
                    f'[{stat["first_timestamp"]}..{stat["last_timestamp"]}] '
                    f'frames={stat["first_frame"]}..{stat["last_frame"]} '
                    f'Repeated connection attempts: {src_ip} -> {dst_ip}:{dst_port} '
                    f'({stat["count"]} SYN packets)'
                )
                log(repeated_conns_log_file, msg)
                repeated_attempts += 1

        return repeated_attempts

    def busy_ips(self, busy_ip_log_file: str, timespan=0.5, size_threshold=50) -> int:
        """Log source IPs with high TCP volume in a short interval."""
        ip_traffic = defaultdict(list)
        busy_count = 0

        for packet in self.packets:
            if packet.haslayer(IP) and packet.haslayer(TCP):
                ip_traffic[packet[IP].src].append((packet[TCP].dport, packet[TCP].time))

        for ip, traffic in ip_traffic.items():
            traffic_times = [float(timestamp) for _, timestamp in traffic]
            ts = max(traffic_times) - min(traffic_times)

            if len(traffic_times) > size_threshold and ts < timespan:
                msg = (
                    f'IP {ip}, '
                    f'Traffic size: {len(traffic_times)}, '
                    f'Timespan: {ts:.9f} seconds'
                )
                log(busy_ip_log_file, msg)
                busy_count += 1

        return busy_count

    def botnet(
        self, botnet_log_file: str, unique_ips_threshold=5, traffic_threshold=50
    ) -> int:
        """Log destination ports contacted by many IPs within a short interval.

        Returns the number of reported ports.
        """
        ip_traffic = defaultdict(list)
        suspicious_ports = 0

        for packet in self.packets:
            if packet.haslayer(IP) and packet.haslayer(TCP):
                ip_traffic[packet[TCP].dport].append((packet[IP].src, packet.time))

        for port, traffic in ip_traffic.items():
            unique_ips = {ip for ip, _ in traffic}
            traffic_times = [float(timestamp) for _, timestamp in traffic]
            timespan = max(traffic_times) - min(traffic_times)

            if len(unique_ips) > unique_ips_threshold and timespan < traffic_threshold:
                msg = (
                    f'Port {port}, '
                    f'Unique IP connections: {len(unique_ips)}, '
                    f'Traffic times: {len(traffic_times)}, Timespan {timespan:.9f} seconds'
                )
                log(botnet_log_file, msg)
                suspicious_ports += 1

        return suspicious_ports

    def hardware(self, hardware_log_file: str) -> set[tuple[str, str]]:
        """Return known vendors for source and destination Ethernet MACs."""
        mac_lookup = manuf.MacParser()
        mac_info: set[tuple[str, str]] = set()

        for packet in self.packets:
            if not packet.haslayer(Ether):
                continue

            ether_layer = packet[Ether]
            src_mac = ether_layer.src
            dst_mac = ether_layer.dst

            src_vendor = mac_lookup.get_manuf(src_mac)
            if src_vendor:
                mac_info.add((src_mac, src_vendor))

            dst_vendor = mac_lookup.get_manuf(dst_mac)
            if dst_vendor:
                mac_info.add((dst_mac, dst_vendor))

        return mac_info
