from datetime import datetime, timezone

from scapy.packet import Packet

def iso_ts_from_packet(pkt: Packet) -> str:
    try:
        timestamp = float(getattr(pkt, "time"))
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except Exception:
        return "unknown_time"
