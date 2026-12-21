from typing import Iterator

from scapy.packet import Packet
from scapy.utils import PcapReader


def read_packets(file: str) -> Iterator[Packet]:
    with PcapReader(file) as reader:
        for packet in reader:
            yield packet
