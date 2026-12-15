from collections import defaultdict

from scapy.all import rdpcap

from netsleuth.utils.iso_timestamp import iso_ts_from_packet
from netsleuth.utils.logger import log


class Detector():
    TCP_SCAN_LOG = 'tmp/suspicious_tcp_flags.log'
    UNUSUAL_PKT_SIZES_LOG = 'tmp/unusual_packet_sizes.log'
    REPEATED_CONNS_LOG = 'tmp/repeated_connections.log'
    BOTNET_LOG = 'tmp/botnet.log'
    BUSY_IP_LOG = 'tmp/busy_ips.log'

    MAX_BYTES = 1500
    MIN_BYTES = 40
    CONNS_THRESHOLD = 5
    TIMESPAN_THRESHOLD = 0.5
    TRAFFIC_SIZE_THRESHOLD = 50
    UNIQUE_IP_THRESHOLD = 5

    def __init__(self, args={}) -> None:
        self.capture = args['<capture.pcap>']
        self.args = args

    def tcp_flags_scan(self) -> str:
        """Detect suspicious TCP flags
        SYN without ACK or FIN without ACK
        """
        suspicious_flags = 0
        pcap = rdpcap(self.capture)

        for i, packet in enumerate(pcap, start=1):
            if packet.haslayer('TCP'):
                flags = packet['TCP'].flags

                if flags == 0x02: # SYN only
                    time_stamp = iso_ts_from_packet(packet)
                    msg = f"[{time_stamp}] frame={i} SYN without ACK: {packet.summary()}"
                    log(self.TCP_SCAN_LOG, msg)
                    suspicious_flags += 1
                elif flags == 0x01: # FIN only
                    time_stamp = iso_ts_from_packet(packet)
                    msg = f"[{time_stamp}] frame={i} FIN without ACK: {packet.summary()}"
                    log(self.TCP_SCAN_LOG, msg)
                    suspicious_flags += 1

        summary =  f"Total packets with suspicious TCP flags detected: {suspicious_flags}"
        summary += f"\nSee log in {self.TCP_SCAN_LOG} for analysis"

        return summary

    def unusual_pkt_sizes(self) -> str:
        unusual_sizes = 0
        pcap = rdpcap(self.capture)

        for i, packet in enumerate(pcap, start=1):
            size = len(packet)
            if size > self.MAX_BYTES or size < self.MIN_BYTES:
                time_stamp = iso_ts_from_packet(packet)
                msg = (
                    f"[{time_stamp}] frame={i} "
                    f"Unusual packet size: {size} bytes, Summary: {packet.summary()}"
                )
                log(self.UNUSUAL_PKT_SIZES_LOG, msg)
                unusual_sizes += 1

        summary = f"Total unusual packets detected: {unusual_sizes}"
        summary += f"\nSee log in {self.UNUSUAL_PKT_SIZES_LOG} for analysis"

        return summary

    def repeated_connections(self) -> str:
        stats = defaultdict(lambda: {
            'count': 0,
            'first_timestamp': None,
            'last_timestamp': None,
            'first_frame': None,
            'last_frame': None
        })
        repeated_attempts = 0

        # Add a key in stats to track (src_ip, dst_ip, port) and connection attempts
        pcap = rdpcap(self.capture)
        for i, packet in enumerate(pcap, start=1):
            if packet.haslayer('IP') and packet.haslayer('TCP'):
                src_ip = packet['IP'].src
                dst_ip = packet['IP'].dst
                dst_port = packet['TCP'].dport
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
            if stat['count'] > self.CONNS_THRESHOLD:
                msg = (
                    f"[{stat['first_timestamp']}..[{stat['last_timestamp']}]] "
                    f"frames={stat['first_frame']}..{stat['last_frame']} "
                    f"Repeated connection attempts: {src_ip} -> {dst_ip}:{dst_port} "
                    f"({stat['count']} packets)"
                )
                log(self.REPEATED_CONNS_LOG, msg)
                repeated_attempts += 1

        summary = f"Total repeated connection attempts detected: {repeated_attempts}"
        summary += f"\nSee log in {self.REPEATED_CONNS_LOG} for analysis"

        return summary

    def busy_ips(self) -> str:
        """Detect IPs generating high traffic volumes within a short timespan."""
        ip_traffic = defaultdict(list)
        busy_count = 0
        packets = rdpcap(self.capture)

        for packet in packets:
            if packet.haslayer('IP') and packet.haslayer('TCP'):
                ip_traffic[packet['IP'].src].append((packet['TCP'].dport, packet['TCP'].time))

        for ip, traffic in ip_traffic.items():
            traffic_times = [float(timestamp) for _, timestamp in traffic]
            timespan = max(traffic_times) - min(traffic_times)

            if len(traffic_times) > self.TRAFFIC_SIZE_THRESHOLD and timespan < self.TIMESPAN_THRESHOLD:
                msg = (
                    f"IP {ip}, "
                    f"Traffic size: {len(traffic_times)}, "
                    f"Timespan: {timespan:.9f} seconds"
                )
                log(self.BUSY_IP_LOG, msg)
                busy_count += 1

        summary = f"Analysis completed, found {busy_count} busy IPs"
        summary += f"\nSee log in {self.BUSY_IP_LOG} for analysis"

        return summary

    def botnet(self) -> str:
        """Detect potential coordinated traffic from multiple source IPs."""
        ip_traffic = defaultdict(list)
        suspicious_ports = 0
        packets = rdpcap(self.capture)

        for packet in packets:
            if packet.haslayer('IP') and packet.haslayer('TCP'):
                ip_traffic[packet['TCP'].dport].append((packet['IP'].src, packet.time))

        for port, traffic in ip_traffic.items():
            unique_ips = {ip for ip, _ in traffic}
            traffic_times = [float(timestamp) for _, timestamp in traffic]
            timespan = max(traffic_times) - min(traffic_times)

            if len(unique_ips) > self.UNIQUE_IP_THRESHOLD and timespan < self.TIMESPAN_THRESHOLD:
                msg = (
                    f"Port {port}, "
                    f"Unique IP connections: {len(unique_ips)}, "
                    f"Traffic times: {len(traffic_times)}, Timespan {timespan:.9f} seconds"
                )
                log(self.BOTNET_LOG, msg)
                suspicious_ports += 1

        summary = f"Analysis completed, found {suspicious_ports} ports with potential coordinated traffic"
        summary += f"\nSee log in {self.BOTNET_LOG} for analysis"

        return summary
