import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.utils import wrpcap

from netsleuth.detectors.detector import Detector
from netsleuth.ingestion.metadata import Metadata
from netsleuth.utils.pcap_reader import read_packets


class DetectorMetadataLayerTypeTests(unittest.TestCase):
    def test_detector_methods_use_scapy_layer_classes(self) -> None:
        syn_packet = IP(src='192.0.2.1', dst='198.51.100.1') / TCP(
            dport=443,
            flags='S',
        )
        repeated_packets = [
            IP(src='192.0.2.1', dst='198.51.100.1')
            / TCP(dport=443, flags='S')
            for _ in range(11)
        ]
        botnet_packets = [
            IP(src=f'192.0.2.{index}', dst='198.51.100.1')
            / TCP(dport=443)
            for index in range(1, 7)
        ]
        for index, packet in enumerate(botnet_packets):
            packet.time = 100 + index

        with patch('netsleuth.detectors.detector.log'):
            self.assertEqual(
                Detector(iter([syn_packet])).tcp_flags_scan('tcp.log'),
                1,
            )
            self.assertEqual(
                Detector(iter(repeated_packets)).repeated_connections('repeated.log'),
                1,
            )
            self.assertEqual(
                Detector(iter(botnet_packets)).botnet('botnet.log'),
                1,
            )

    def test_tcp_flags_scan_detects_syn_with_extra_flags(self) -> None:
        syn_with_ecn = IP() / TCP(flags=0xC2)

        with patch('netsleuth.detectors.detector.log'):
            found = Detector(iter([syn_with_ecn])).tcp_flags_scan('tcp.log')

        self.assertEqual(found, 1)

    def test_repeated_connections_ignores_non_syn_tcp_packets(self) -> None:
        data_packets = [
            IP(src='192.0.2.1', dst='198.51.100.1') / TCP(dport=443, flags='A')
            for _ in range(11)
        ]

        with patch('netsleuth.detectors.detector.log'):
            found = Detector(iter(data_packets)).repeated_connections('repeated.log')

        self.assertEqual(found, 0)

    def test_metadata_methods_use_scapy_layer_classes(self) -> None:
        packets = [
            IP(src='192.0.2.1', dst='198.51.100.1') / TCP(dport=443),
            IP(src='192.0.2.1', dst='198.51.100.53') / UDP(dport=53),
            IP(src='192.0.2.2', dst='198.51.100.2') / ICMP(),
        ]
        metadata = Metadata(packets)

        protocols = metadata.protocol_distribution()
        self.assertIn('TCP: 1', protocols)
        self.assertIn('UDP: 1', protocols)
        self.assertIn('ICMP: 1', protocols)
        self.assertIn('Total IP packets: 3', protocols)
        self.assertIn('192.0.2.1', metadata.busiest_ips())

        ports = metadata.busiest_ports()
        self.assertIn('443', ports)
        self.assertIn('53', ports)

    def test_pcap_reader_import_reads_packets(self) -> None:
        packet = IP(src='192.0.2.1', dst='198.51.100.1') / TCP(dport=443)

        with tempfile.TemporaryDirectory() as temp_dir:
            capture_file = Path(temp_dir) / 'capture.pcap'
            wrpcap(str(capture_file), [packet])

            packets = list(read_packets(str(capture_file)))

        self.assertEqual(len(packets), 1)
        self.assertTrue(packets[0].haslayer(IP))
        self.assertTrue(packets[0].haslayer(TCP))


if __name__ == '__main__':
    unittest.main()
