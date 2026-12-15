from typing import Iterator

from scapy.all import PcapReader, Packet


def read_packets(file: str) -> Iterator[Packet]:
    with PcapReader(file) as reader:
        for packet in reader:
            yield packet
