import unittest
from unittest.mock import patch

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6

from netsleuth.analysers.analyser import Analyser


class AnalysisBugRegressionTests(unittest.TestCase):
    def test_dns_correlation_counts_only_traffic_after_the_response(self) -> None:
        client_ip = '192.0.2.10'
        resolved_ip = '203.0.113.9'
        before_response = IP(src=client_ip, dst=resolved_ip) / TCP(dport=443)
        response = (
            IP(src='198.51.100.53', dst=client_ip)
            / UDP(sport=53, dport=53000)
            / DNS(
                qr=1,
                qd=DNSQR(qname='example.test'),
                an=DNSRR(
                    rrname='example.test',
                    type='A',
                    rdata=resolved_ip,
                ),
                ancount=1,
            )
        )
        after_response = IP(src=client_ip, dst=resolved_ip) / TCP(dport=443)

        with patch('netsleuth.analysers.analyser.log') as log:
            found = Analyser(
                [before_response, response, after_response]
            ).dns_req_resp_correlation('correlation.log')

        self.assertEqual(found, 1)
        log.assert_called_once()

    def test_dns_methods_skip_dns_packets_without_an_ip_layer(self) -> None:
        query = DNS(qd=DNSQR(qname='example.test'))
        response = DNS(
            qr=1,
            qd=DNSQR(qname='example.test'),
            an=DNSRR(
                rrname='example.test',
                type='A',
                rdata='203.0.113.9',
            ),
            ancount=1,
        )

        self.assertEqual(Analyser([query]).dns_traffic_volume('volume.log')[0], 0)
        self.assertEqual(
            Analyser([response]).dns_req_resp_correlation('correlation.log'),
            0,
        )

    def test_dns_volume_counts_ipv6_queries(self) -> None:
        query = (
            IPv6(src='2001:db8::10', dst='2001:db8::53')
            / UDP(sport=53000, dport=53)
            / DNS(qd=DNSQR(qname='example.test'))
        )

        suspicious_count, queries = Analyser([query]).dns_traffic_volume(
            'volume.log'
        )

        self.assertEqual(suspicious_count, 0)
        self.assertEqual(queries['2001:db8::10'], 1)

    def test_dns_correlation_matches_ipv6_aaaa_answers(self) -> None:
        client_ip = '2001:db8::10'
        resolved_ip = '2001:db8::99'
        response = (
            IPv6(src='2001:db8::53', dst=client_ip)
            / UDP(sport=53, dport=53000)
            / DNS(
                qr=1,
                qd=DNSQR(qname='example.test'),
                an=DNSRR(
                    rrname='example.test',
                    type='A',
                    rdata='203.0.113.99',
                )
                / DNSRR(
                    rrname='example.test',
                    type='AAAA',
                    rdata=resolved_ip,
                ),
                ancount=2,
            )
        )
        traffic = IPv6(src=client_ip, dst=resolved_ip) / TCP(dport=443)

        with patch('netsleuth.analysers.analyser.log'):
            found = Analyser([response, traffic]).dns_req_resp_correlation(
                'correlation.log'
            )

        self.assertEqual(found, 1)

    def test_dns_queries_count_all_answer_records(self) -> None:
        response = DNS(
            qr=1,
            qd=DNSQR(qname='example.test'),
            an=DNSRR(
                rrname='example.test',
                type='A',
                rdata='203.0.113.1',
            )
            / DNSRR(
                rrname='example.test',
                type='A',
                rdata='203.0.113.2',
            ),
            ancount=2,
        )

        with (
            patch('netsleuth.analysers.analyser.log'),
            patch('netsleuth.analysers.analyser.console_info'),
        ):
            result = Analyser([response]).dns_queries('queries.log')

        self.assertEqual(result['responses'], 2)

    def test_dns_ttl_checks_all_answer_records(self) -> None:
        response = DNS(
            qr=1,
            an=DNSRR(
                rrname='example.test',
                type='A',
                rdata='203.0.113.1',
                ttl=30,
            )
            / DNSRR(
                rrname='example.test',
                type='A',
                rdata='203.0.113.2',
                ttl=500,
            ),
            ancount=2,
        )

        with (
            patch('netsleuth.analysers.analyser.log'),
            patch('netsleuth.analysers.analyser.console_info'),
        ):
            found = Analyser([response]).dns_ttl('ttl.log', threshold=300)

        self.assertEqual(found, 1)

    def test_dns_flux_uses_all_answer_ttls_when_computing_median(self) -> None:
        answers = [
            DNSRR(
                rrname='example.test',
                type='A',
                rdata=f'203.0.113.{index}',
                ttl=ttl,
            )
            for index, ttl in enumerate((30, 30, 300), start=1)
        ]
        answer_chain = answers[0] / answers[1] / answers[2]
        response = DNS(qr=1, an=answer_chain, ancount=len(answers))

        findings = Analyser([response]).dns_flux(ip_threshold=4, ttl_threshold=100)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['median_ttl'], 30)

    def test_dns_flux_string_name_fallback_preserves_allow_list_matching(self) -> None:
        answers = [
            DNSRR(
                rrname='allowlisted.test',
                type='A',
                rdata=f'203.0.113.{index}',
            )
            for index in range(1, 6)
        ]
        for answer in answers:
            answer.fields['rrname'] = 'allowlisted.test'
        answer_chain = answers[0]
        for answer in answers[1:]:
            answer_chain = answer_chain / answer
        response = DNS(qr=1, an=answer_chain, ancount=len(answers))

        findings = Analyser([response]).dns_flux(
            allow_list={'allowlisted.test'},
        )

        self.assertEqual(findings, [])

    def test_zero_dns_thresholds_are_not_replaced_by_defaults(self) -> None:
        query = DNS(qd=DNSQR(qname='x.xyz'))
        response = DNS(
            qr=1,
            qd=DNSQR(qname='example.test'),
            an=DNSRR(
                rrname='example.test',
                type='A',
                rdata='203.0.113.9',
                ttl=30,
            ),
            ancount=1,
        )

        with (
            patch('netsleuth.analysers.analyser.log'),
            patch('netsleuth.analysers.analyser.console_info'),
        ):
            self.assertEqual(
                Analyser([query]).dns_query_names('query-names.log', threshold=0),
                1,
            )
            self.assertEqual(
                Analyser([response]).dns_ttl('ttl.log', threshold=0),
                0,
            )


if __name__ == '__main__':
    unittest.main()
