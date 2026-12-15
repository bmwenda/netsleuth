from typing import Dict, Iterable

import chardet
from scapy.packet import Packet

from netsleuth.utils.iso_timestamp import iso_ts_from_packet
from netsleuth.utils.logger import log


class Analyser():

    def __init__(self, packets: Iterable[Packet]) -> None:
        self.packets = packets

    # TODO: Detect signatures for common payloads with regex
    def payload_analyser(self, payload_log_file: str) -> str:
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

        summary = (
        f"Analysis summary: \n"
        f"Total packets: {total:,}, with payload: {with_payload:,} \n"
        f"See log in {payload_log_file} for decoded contents"
        )

        return summary

    def dns_analyser(self) -> str:
        summary = ''
        return summary
