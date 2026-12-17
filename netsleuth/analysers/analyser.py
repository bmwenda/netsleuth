from collections import defaultdict
from typing import Dict, Iterable

import chardet
from scapy.packet import Packet
from scapy.all import DNS, DNSRR, IP

from netsleuth.utils.console_print import console_info
from netsleuth.utils.iso_timestamp import iso_ts_from_packet
from netsleuth.utils.logger import log


class Analyser():

    DNS_QUERY_THRESHOLD = 10
    DNS_TTL_THRESHOLD = 300
    DNS_QUERY_NAME_THRESHOLD = 20
    UNCOMMON_TLDS = UNCOMMON_TLDS = {
    ".xyz", ".top", ".info",
    ".click", ".buzz", ".work",
    ".loan", ".win", ".gq",
    ".tk", ".ml", ".cf",
}

    def __init__(self, packets: Iterable[Packet]) -> None:
        self.packets = packets

    # TODO: Detect signatures for common payloads with regex
    def payload_analyser(self, payload_log_file: str) -> Dict[str, int]:
        total = 0
        with_payload = 0

        for i, packet in enumerate(self.packets):
            total += 1

            if packet.haslayer('IP') and (packet.haslayer('TCP') or packet.haslayer('UDP')):
                pkt_timestamp = iso_ts_from_packet(packet)
                src_ip, dst_ip = packet['IP'].src, packet['IP'].dst

                if packet.haslayer('TCP'):
                    proto = 'TCP'
                    l4_attrs = packet['TCP']
                else:
                    proto = 'UDP'
                    l4_attrs = packet['UDP']

                dst_port = getattr(l4_attrs, 'dport', None)
                src_port = getattr(l4_attrs, 'sport', None)
                payload = bytes(l4_attrs.payload)

                if payload:
                    with_payload += 1
                    try:
                        encoding = chardet.detect(payload).get('encoding')
                        decoded = payload.decode(encoding) if encoding else payload.decode('utf-8', errors='ignore')
                        msg = f"[{pkt_timestamp}] frame={i} {proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port} payload decoded:\n{decoded}\n"
                        log(payload_log_file, msg)

                    except Exception as e:
                        error =  f"[{pkt_timestamp}] frame={i} {proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port} error encoding payload: {e} len={len(payload)}"
                        log(payload_log_file, error)

        return { "total_packets": total, "with_payload": with_payload }

    def dns_queries(self, dns_queries_log: str) -> Dict[str, int]:
        queries = 0
        responses = 0

        for packet in self.packets:
            if not packet.haslayer('DNS'):
                continue

            dns_pkt = packet['DNS']

            if dns_pkt.qd and dns_pkt.qr == 0: # A readable DNS query
                try:
                    qname = dns_pkt['DNSQR'].qname.decode(errors="ignore").rstrip(".")
                except Exception:
                    qname = str(dns_pkt['DNSQR'].qname)

                qry_msg = f"DNS query: {qname}"
                console_info(qry_msg)
                log(dns_queries_log, qry_msg)

                queries += 1

            if dns_pkt.an and dns_pkt.qr == 1: # A readable DNS response
                # Iterate over all answer records
                for i in range(int(dns_pkt.ancount or 0)):
                    rr = dns_pkt.an[i]
                    if isinstance(rr, DNSRR):
                        try:
                            rr_name = rr.rrname.decode(errors="ignore").rstrip(".")
                        except Exception:
                            rr_name = str(rr.rrname)

                        rsp_msg = f"\tDNS response: {rr_name} -> {rr.rdata}"
                        console_info(rsp_msg)
                        log(dns_queries_log, rsp_msg)

                        responses += 1

        return { "queries": queries, "responses": responses }

    def dns_traffic_volume(self, dns_traffic_log) -> tuple[int, defaultdict[str, int]]:
        """Report source IPs that exceed DNS query volume threshold."""
        dns_queries: defaultdict[str, int] = defaultdict(int)
        suspicious_count = 0

        for packet in self.packets:
            if packet.haslayer('DNS') and packet['DNS'].qd and packet['DNS'].qr == 0:
                dns_queries[packet[IP].src] += 1

        for ip, count in dns_queries.items():
            if count > self.DNS_QUERY_THRESHOLD:
                msg = f"High DNS query volume from IP {ip}, Queries: {count}"
                console_info(msg)
                log(dns_traffic_log, msg)

                suspicious_count += 1

        return suspicious_count, dns_queries

    def dns_ttl(self, dns_ttl_log: str, threshold=300) -> int:
        """Find DNS responses with short TTL"""
        found = 0

        for packet in self.packets:
            if packet.haslayer('DNS') and packet['DNS'].an and packet['DNS'].qr == 1:
                for answer in packet['DNS'].an:
                    if isinstance(answer, DNSRR):
                        if answer.ttl < (threshold or self.DNS_TTL_THRESHOLD):
                            msg = f"Short TTL: {answer.rrname.decode(errors='ignore')} -> TTL: {answer.ttl}"
                            console_info(msg)
                            log(dns_ttl_log, msg)

                            found += 1

        return found

    def dns_nxdomain(self, nx_domain_log: str) -> int:
        nxdomain_count = 0

        for packet in self.packets:
            if not packet.haslayer('DNS'): continue

            dns_pkt = packet['DNS']

            if dns_pkt.qd and dns_pkt.qr == 1 and dns_pkt.rcode == 3: # rcode 3 is nx domain response
                try:
                    qname = dns_pkt['DNSQR'].qname.decode(errors='ignore').rstrip('.')
                except Exception:
                    qname = str(dns_pkt['DNSQR'].qname)

                msg = f"NXDomain: {qname}"
                console_info(msg)
                log(nx_domain_log, msg)

                nxdomain_count += 1

        return nxdomain_count

    def dns_query_names(self, dns_qry_names_log: str, threshold=20) -> int:
        large_names = 0

        for packet in self.packets:
            if not packet.haslayer('DNS'): continue

            dns_pkt = packet['DNS']

            if dns_pkt.qr == 0 and dns_pkt.qd:
                try:
                    qname = dns_pkt['DNSQR'].qname.decode(errors='ignore').rstrip('.')
                except Exception:
                    qname = str(dns_pkt['DNSQR'].qname)

                if len(qname) > (threshold or self.DNS_QUERY_NAME_THRESHOLD):
                    msg = f"Large query name: {qname}, length: {len(qname)}"
                    console_info(msg)
                    log(dns_qry_names_log, msg)

                    large_names += 1

        return large_names

    def dns_uncommon_tlds(self, uncommon_tlds=set()) -> defaultdict[str, int]:
        """Find uncommon TLDs in DNS requests"""
        found_tlds: defaultdict[str, int] = defaultdict(int)
        watched_tlds = uncommon_tlds | self.UNCOMMON_TLDS

        for packet in self.packets:
            if not packet.haslayer('DNS'): continue

            dns_pkt = packet['DNS']

            if dns_pkt.qd and dns_pkt.qr == 0:
                try:
                    qname = dns_pkt['DNSQR'].qname.decode(errors='ignore').rstrip('.')
                except Exception:
                    qname = str(dns_pkt['DNSQR'].qname).rstrip('.')

                if not qname: continue

                parts = qname.split('.')

                if len(parts) >= 2:
                    domain = "." + parts[-1]
                    if domain in watched_tlds:
                        found_tlds[domain] += 1

        return found_tlds
