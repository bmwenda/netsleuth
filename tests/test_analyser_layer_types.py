import unittest
from unittest.mock import patch

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

from netsleuth.analysers.analyser import Analyser


class AnalyserLayerTypeTests(unittest.TestCase):
    def test_dns_methods_accept_scoped_scapy_layer_classes(self) -> None:
        query_name = 'long-query-name-for-layer-test.xyz'
        query = (
            IP(src='192.0.2.10', dst='198.51.100.53')
            / UDP(sport=12345, dport=53)
            / DNS(qd=DNSQR(qname=query_name))
        )
        response = (
            IP(src='198.51.100.53', dst='192.0.2.10')
            / UDP(sport=53, dport=12345)
            / DNS(
                qr=1,
                qd=DNSQR(qname=query_name),
                an=DNSRR(rrname=query_name, type='A', rdata='203.0.113.1', ttl=30),
                ancount=1,
            )
        )
        nxdomain = (
            IP(src='198.51.100.53', dst='192.0.2.10')
            / UDP(sport=53, dport=12345)
            / DNS(qr=1, rcode=3, qd=DNSQR(qname='missing.example'))
        )
        analyser = Analyser([query, response, nxdomain])

        with (
            patch('netsleuth.analysers.analyser.console_info'),
            patch('netsleuth.analysers.analyser.log'),
        ):
            self.assertEqual(
                analyser.dns_queries('queries.log'),
                {'queries': 1, 'responses': 1},
            )
            suspicious_count, queries = analyser.dns_traffic_volume('volume.log')
            self.assertEqual(suspicious_count, 0)
            self.assertEqual(queries['192.0.2.10'], 1)
            self.assertEqual(analyser.dns_ttl('ttl.log'), 1)
            self.assertEqual(analyser.dns_nxdomain('nxdomain.log'), 1)
            self.assertEqual(analyser.dns_query_names('query-names.log'), 1)

        self.assertEqual(dict(analyser.dns_uncommon_tlds()), {'.xyz': 1})

    def test_payload_analysis_accepts_scoped_ip_and_tcp_layer_classes(self) -> None:
        packet = IP(src='192.0.2.10', dst='198.51.100.20') / TCP() / Raw(
            load=b'test payload'
        )

        with (
            patch('netsleuth.analysers.analyser.decode_payload', return_value='decoded'),
            patch('netsleuth.analysers.analyser.log'),
        ):
            result = Analyser([packet]).payload_analyser('payload.log')

        self.assertEqual(result, {'total_packets': 1, 'with_payload': 1})


if __name__ == '__main__':
    unittest.main()
