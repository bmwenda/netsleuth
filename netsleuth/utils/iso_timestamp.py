from datetime import UTC, datetime

from scapy.packet import Packet


def iso_ts_from_packet(pkt: Packet) -> str:
    try:
        timestamp = float(pkt.time)
        return datetime.fromtimestamp(timestamp, tz=UTC).isoformat()
    except Exception:
        return "unknown_time"
