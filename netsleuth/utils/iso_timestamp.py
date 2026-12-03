from datetime import datetime, timezone

def iso_ts_from_packet(pkt) -> str:
    #Return ISO-8601 UTC timestamp string for the packet capture time.
    try:
        ts = float(getattr(pkt, "time", None))
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except Exception:
        return "unknown_time"
