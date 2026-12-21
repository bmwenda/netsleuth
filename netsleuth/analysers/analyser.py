import ipaddress
import statistics
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from typing import Any

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet

from netsleuth.utils.console_print import console_info
from netsleuth.utils.helpers import decode_payload
from netsleuth.utils.iso_timestamp import iso_ts_from_packet
from netsleuth.utils.logger import log

# TODO:
"""
1. [x] Standardise Scapy layer access to use layer classes
2. [x] Add accurate docstrings to all functions
3. [x] Standardise formatting and style across packet-processing modules
4. [x] Check for obvious and critical bugs
5. Code improvements, diomatic python etc
6. Remove unwanted code
"""


class Analyser:
    """Run packet and DNS analyses over a supplied packet iterable."""

    DNS_QUERY_THRESHOLD = 10
    DNS_TTL_THRESHOLD = 300
    DNS_QUERY_NAME_THRESHOLD = 20
    DNS_PORT = 53
    SECONDARY_IP_THRESHOLD_MAX = 3
    UNCOMMON_TLDS = UNCOMMON_TLDS = {
        '.xyz',
        '.top',
        '.info',
        '.click',
        '.buzz',
        '.work',
        '.loan',
        '.win',
        '.gq',
        '.tk',
        '.ml',
        '.cf',
    }

    def __init__(self, packets: Iterable[Packet]) -> None:
        self.packets = packets

    @staticmethod
    def _ip_addresses(packet: Packet) -> tuple[str, str] | None:
        """Return source and destination addresses for an IPv4/IPv6 packet."""
        if packet.haslayer(IP):
            return packet[IP].src, packet[IP].dst
        if packet.haslayer(IPv6):
            return packet[IPv6].src, packet[IPv6].dst
        return None

    @staticmethod
    def _dns_answers(dns_data: DNS) -> Iterator[DNSRR]:
        """Yield answer records from Scapy's linked DNS answer layers."""
        for index in range(1, int(dns_data.ancount or 0) + 1):
            answer = dns_data.getlayer(DNSRR, nb=index)
            if not isinstance(answer, DNSRR):
                break
            yield answer

    # TODO: Detect signatures for common payloads with regex
    def payload_analyser(self, payload_log_file: str) -> dict[str, int]:
        """Decode and log non-empty TCP/UDP payloads in IP packets.

        Returns the total number of packets and number of packets containing payload.
        """
        total = 0
        with_payload = 0

        for i, packet in enumerate(self.packets):
            total += 1

            if packet.haslayer(IP) and (packet.haslayer(TCP) or packet.haslayer(UDP)):
                pkt_timestamp = iso_ts_from_packet(packet)
                src_ip, dst_ip = packet[IP].src, packet[IP].dst

                if packet.haslayer(TCP):
                    proto = 'TCP'
                    l4_attrs = packet[TCP]
                else:
                    proto = 'UDP'
                    l4_attrs = packet[UDP]

                dst_port = getattr(l4_attrs, 'dport', None)
                src_port = getattr(l4_attrs, 'sport', None)
                payload = bytes(l4_attrs.payload)

                if payload:
                    with_payload += 1
                    try:
                        decoded = decode_payload(payload)
                        msg = f'[{pkt_timestamp}] frame={i} {proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port} payload decoded:\n{decoded}\n'
                        log(payload_log_file, msg)

                    except Exception as e:
                        error = f'[{pkt_timestamp}] frame={i} {proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port} error encoding payload: {e} len={len(payload)}'
                        log(payload_log_file, error)

        return {'total_packets': total, 'with_payload': with_payload}

    def dns_queries(self, dns_queries_log: str) -> dict[str, int]:
        """Log DNS query and response records.

        Returns query packet count and DNS answers record count
        """
        queries = 0
        responses = 0

        for packet in self.packets:
            if not packet.haslayer(DNS):
                continue

            dns_data = packet[DNS]

            if dns_data.qd and dns_data.qr == 0:  # A readable DNS query
                try:
                    qname = dns_data[DNSQR].qname.decode(errors='ignore').rstrip('.')
                except Exception:
                    qname = str(dns_data[DNSQR].qname)

                qry_msg = f'DNS query: {qname}'
                console_info(qry_msg)
                log(dns_queries_log, qry_msg)

                queries += 1

            if dns_data.an and dns_data.qr == 1:  # A readable DNS response
                for rr in self._dns_answers(dns_data):
                    try:
                        rr_name = rr.rrname.decode(errors='ignore').rstrip('.')
                    except Exception:
                        rr_name = str(rr.rrname)

                    rsp_msg = f'\tDNS response: {rr_name} -> {rr.rdata}'
                    console_info(rsp_msg)
                    log(dns_queries_log, rsp_msg)

                    responses += 1

        return {'queries': queries, 'responses': responses}

    def dns_traffic_volume(self, dns_traffic_log) -> tuple[int, defaultdict[str, int]]:
        """Count DNS query packets by IP source and log high-volume sources.

        A source is high-volume when its count is greater than
        ``DNS_QUERY_THRESHOLD``. Returns the source count and a mapping of
        every observed source to its query count.
        """
        dns_queries: defaultdict[str, int] = defaultdict(int)
        suspicious_count = 0

        for packet in self.packets:
            if not packet.haslayer(DNS):
                continue

            dns_data = packet[DNS]
            if not (dns_data.qd and dns_data.qr == 0):
                continue

            addresses = self._ip_addresses(packet)
            if addresses is not None:
                source_ip, _ = addresses
                dns_queries[source_ip] += 1

        for ip, count in dns_queries.items():
            if count > self.DNS_QUERY_THRESHOLD:
                msg = f'High DNS query volume from IP {ip}, Queries: {count}'
                console_info(msg)
                log(dns_traffic_log, msg)

                suspicious_count += 1

        return suspicious_count, dns_queries

    def dns_ttl(self, dns_ttl_log: str, threshold: int | None = 300) -> int:
        """Log DNS answer records whose TTL is below the threshold.

        Returns the number of matching answer records.
        """
        if threshold is None:
            threshold = self.DNS_TTL_THRESHOLD

        found = 0

        for packet in self.packets:
            if packet.haslayer(DNS) and packet[DNS].an and packet[DNS].qr == 1:
                for answer in packet[DNS].an:
                    if isinstance(answer, DNSRR):
                        if answer.ttl < threshold:
                            msg = f'Short TTL: {answer.rrname.decode(errors="ignore")} -> TTL: {answer.ttl}'
                            console_info(msg)
                            log(dns_ttl_log, msg)

                            found += 1

        return found

    def dns_nxdomain(self, nx_domain_log: str) -> int:
        """Log DNS responses with NXDOMAIN status and return their count."""
        nxdomain_count = 0

        for packet in self.packets:
            if not packet.haslayer(DNS):
                continue

            dns_data = packet[DNS]

            if (
                dns_data.qd and dns_data.qr == 1 and dns_data.rcode == 3
            ):  # rcode 3 is nx domain response
                try:
                    qname = dns_data[DNSQR].qname.decode(errors='ignore').rstrip('.')
                except Exception:
                    qname = str(dns_data[DNSQR].qname)

                msg = f'NXDomain: {qname}'
                console_info(msg)
                log(nx_domain_log, msg)

                nxdomain_count += 1

        return nxdomain_count

    def dns_query_names(
        self, dns_qry_names_log: str, threshold: int | None = 20
    ) -> int:
        """Log DNS query names longer than the configured character limit.

        Returns the number of matching query packets.
        """
        if threshold is None:
            threshold = self.DNS_QUERY_NAME_THRESHOLD

        large_names = 0

        for packet in self.packets:
            if not packet.haslayer(DNS):
                continue

            dns_data = packet[DNS]

            if dns_data.qr == 0 and dns_data.qd:
                try:
                    qname = dns_data[DNSQR].qname.decode(errors='ignore').rstrip('.')
                except Exception:
                    qname = str(dns_data[DNSQR].qname)

                if len(qname) > threshold:
                    msg = f'Large query name: {qname}, length: {len(qname)}'
                    console_info(msg)
                    log(dns_qry_names_log, msg)

                    large_names += 1

        return large_names

    def dns_uncommon_tlds(self, uncommon_tlds=None) -> defaultdict[str, int]:
        """Count DNS queries whose final label is in the watched TLD set.

        The watched set combines ``UNCOMMON_TLDS`` with ``uncommon_tlds``.
        Returns counts keyed by TLD suffix`.
        """
        if uncommon_tlds is None:
            uncommon_tlds = set()
        found_tlds: defaultdict[str, int] = defaultdict(int)
        watched_tlds = uncommon_tlds | self.UNCOMMON_TLDS

        for packet in self.packets:
            if not packet.haslayer(DNS):
                continue

            dns_data = packet[DNS]

            if dns_data.qd and dns_data.qr == 0:
                try:
                    qname = dns_data[DNSQR].qname.decode(errors='ignore').rstrip('.')
                except Exception:
                    qname = str(dns_data[DNSQR].qname).rstrip('.')

                if not qname:
                    continue

                parts = qname.split('.')

                if len(parts) >= 2:
                    domain = '.' + parts[-1]
                    if domain in watched_tlds:
                        found_tlds[domain] += 1

        return found_tlds

    def dns_req_resp_correlation(self, correlation_log: str) -> int:
        """Log traffic to resolved addresses captured after DNS responses."""
        packets = list(self.packets)
        resolved_ips: defaultdict[str, dict[str, int]] = defaultdict(dict)

        for index, packet in enumerate(packets):
            if not packet.haslayer(DNS):
                continue

            dns_data = packet[DNS]

            if dns_data.an and dns_data.qr == 1:
                addresses = self._ip_addresses(packet)
                if addresses is None:
                    continue
                _, client_ip = addresses

                for answer in self._dns_answers(dns_data):
                    if answer.type in (1, 28):
                        resolved_ip = str(answer.rdata)
                        previous_index = resolved_ips[client_ip].get(resolved_ip)
                        if previous_index is None or index < previous_index:
                            resolved_ips[client_ip][resolved_ip] = index

        found = 0

        for index, packet in enumerate(packets):
            addresses = self._ip_addresses(packet)
            if addresses is None:
                continue

            src_ip, dst_ip = addresses
            response_index = resolved_ips.get(src_ip, {}).get(dst_ip)

            if response_index is None or index <= response_index:
                continue

            found += 1

            if packet.haslayer(TCP):
                protocol = 'TCP'
            elif packet.haslayer(UDP):
                protocol = 'UDP'
            else:
                protocol = 'IP'

            msg = f'{src_ip} -> {dst_ip} Protocol: {protocol}'
            log(correlation_log, msg)

        return found

    def dns_resolvers(
        self, dns_servers_log: str, check_dns_port=True, allowed_resolvers=None
    ) -> str:
        """Summarise DNS query destinations and optionally check an allow list."""
        if allowed_resolvers is None:
            allowed_resolvers = set()

        queries_by_server = defaultdict(int)  # No. of queries per server
        clients_by_server = defaultdict(set)  # Clients querying each server

        for packet in self.packets:
            if not packet.haslayer(DNS):
                continue

            addresses = self._ip_addresses(packet)
            if addresses is None:
                continue

            dns_data = packet[DNS]

            if dns_data.qd and dns_data.qr == 0:
                if check_dns_port:
                    is_dns_port = (
                        packet.haslayer(TCP) and packet[TCP].dport == self.DNS_PORT
                    ) or (packet.haslayer(UDP) and packet[UDP].dport == self.DNS_PORT)

                    if not is_dns_port:
                        continue

                client_ip, server_ip = addresses

                queries_by_server[server_ip] += 1
                clients_by_server[server_ip].add(client_ip)

        msg = 'DNS resolvers by query count'.title()
        log(dns_servers_log, msg)

        for server_ip, count in sorted(
            queries_by_server.items(), key=lambda pair: (-pair[1], pair[0])
        ):
            scope = 'private' if self._is_private_ip(server_ip) else 'public'
            msg = (
                f'{server_ip} queries={count} clients={len(clients_by_server[server_ip])} '
                f'scope={scope}'
            )
            log(dns_servers_log, msg)

        msg = '\nDNS resolvers not allowed'.title()
        log(dns_servers_log, msg)
        not_allowed_count = 0

        if allowed_resolvers:
            for server_ip, count in sorted(
                queries_by_server.items(), key=lambda pair: (-pair[1], pair[0])
            ):
                if server_ip not in allowed_resolvers:
                    not_allowed_count += 1
                    scope = 'private' if self._is_private_ip(server_ip) else 'public'
                    msg = (
                        f'{server_ip} queries={count} clients={len(clients_by_server[server_ip])} '
                        f'scope={scope}'
                    )
                    log(dns_servers_log, msg)

        summary = (
            f'Found {len(queries_by_server)} DNS resolvers. '
            f'{not_allowed_count} are not in the allow list\n'
            f'See {dns_servers_log} for more details'
        )

        return summary

    def dns_flux(
        self,
        flux_log: str,
        window_size=60,
        ip_threshold=5,
        ttl_threshold=300,
        allow_list=None,
    ) -> list[dict[str, Any]]:
        """Find domains with high DNS answer-address diversity."""
        if allow_list is None:
            allow_list = set()

        records: dict[str, list[tuple[float, str, int | None]]] = defaultdict(list)

        for packet in self.packets:
            if not packet.haslayer(DNS):
                continue

            dns_layer = packet[DNS]

            if not (dns_layer.an and dns_layer.qr == 1):
                continue

            for rr in self._dns_answers(dns_layer):
                if rr.type not in (1, 28):
                    continue  # A, AAAA records only

                try:
                    domain = rr.rrname.decode(errors='ignore').rstrip('.').lower()
                except (AttributeError, UnicodeError):
                    domain = str(rr.rrname).rstrip('.').lower()

                timestamp = float(getattr(packet, 'time', 0.0))
                ip = str(rr.rdata)
                ttl = getattr(rr, 'ttl', None)

                records[domain].append((timestamp, ip, ttl))

        # Analyse the records within window_size and find IPs with high flux per window
        flagged = []

        for domain, items in records.items():
            if domain in allow_list:
                continue

            items.sort(key=lambda item: item[0])  # sort items by timestamp

            # Stats for the whole capture
            all_ips = {ip for _, ip, _ in items}
            all_ttls = [ttl for *_, ttl in items if ttl is not None]

            median_ttl = statistics.median(all_ttls) if all_ttls else None
            is_short_ttl = median_ttl is not None and median_ttl < ttl_threshold

            left = 0
            best_unique_ip_count = 0
            best_window = (None, None)
            ip_counts: dict[str, int] = Counter()

            for right in range(len(items)):
                current_timestamp, current_ip, _ = items[right]
                ip_counts[current_ip] += 1

                while current_timestamp - items[left][0] > window_size:
                    expired_ip = items[left][1]
                    ip_counts[expired_ip] -= 1

                    if ip_counts[expired_ip] == 0:
                        del ip_counts[expired_ip]

                    left += 1

                unique_ip_count = len(ip_counts)

                if unique_ip_count > best_unique_ip_count:
                    best_unique_ip_count = unique_ip_count
                    best_window = (items[left][0], current_timestamp)

            # Flag domain if:
            # 1. It exceeds ip_threshold count within a window (high IP diversity)
            # 2. Has moderate IP diversity but with short ttl

            has_high_ip_diversity = best_unique_ip_count >= ip_threshold
            secondary_ip_threshold = max(
                self.SECONDARY_IP_THRESHOLD_MAX, ip_threshold - 2
            )

            if has_high_ip_diversity or (
                best_unique_ip_count >= secondary_ip_threshold and is_short_ttl
            ):
                flagged.append(
                    {
                        'domain': domain,
                        'unique_ips_in_window': best_unique_ip_count,
                        'window_start': best_window[0],
                        'window_end': best_window[1],
                        'total_unique_ips': len(all_ips),
                        'median_ttl': median_ttl,
                        'short_ttl': is_short_ttl,
                    }
                )

        return flagged

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_private
        except Exception:
            return False
