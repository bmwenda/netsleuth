from typing import Dict

import chardet
from scapy.all import rdpcap

from netsleuth.utils.iso_timestamp import iso_ts_from_packet
from netsleuth.utils.logger import log


class Analyser():
    PAYLOAD_LOG = 'tmp/payload_analysis.log'

    def __init__(self, args={}) -> None:
        self.capture = args['<capture.pcap>']
        self.args = args

    # TODO: Detect signatures for common payloads with regex
    def payload_analyser(self) -> str:
        packets = rdpcap(self.capture)
        total = 0
        with_payload = 0

        for i, packet in enumerate(packets):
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
                        log(self.PAYLOAD_LOG, msg)

                    except Exception as e:
                        error =  f"[{pkt_timestamp}] frame={i} {proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port} error encoding payload: {e} len={len(payload)}"
                        log(self.PAYLOAD_LOG, error)

        summary = (
        f"Analysis summary: \n"
        f"Total packets: {total:,}, with payload: {with_payload:,} \n"
        f"See log in {self.PAYLOAD_LOG} for decoded contents"
        )

        return summary
