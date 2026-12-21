from typing import Iterator

from scapy.packet import Packet
from scapy.utils import PcapReader


def read_packets(file: str) -> Iterator[Packet]:
    """Yield packets from a PCAP file, closing the reader when iteration ends."""
    with PcapReader(file) as reader:
        for packet in reader:
            yield packet
