"""Convert an exact time to a named time zone using local zone data."""
import re
from datetime import datetime, timezone


def convert(value, zone):
    """Accept ISO 8601 with an offset or Z, or Unix seconds."""
    if re.fullmatch(r"[0-9]{1,11}", value):
        moment = datetime.fromtimestamp(int(value), timezone.utc)
    else:
        moment = datetime.fromisoformat(re.sub(r"[Zz]$", "+00:00", value))
    if moment.utcoffset() is None:
        raise ValueError("time needs an offset such as Z or -06:00")
    if zone == "UTC":
        place = timezone.utc
    else:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
        try:
            place = ZoneInfo(zone)
        except (ZoneInfoNotFoundError, OSError, ValueError):
            raise ValueError("unknown time zone or no local zone data; use a name such as America/Chicago") from None
    try:
        local = moment.astimezone(place)
        utc = moment.astimezone(timezone.utc)
    except OverflowError:
        raise ValueError("time is out of range") from None
    return {"utc": utc.isoformat(), "zone": zone, "local": local.isoformat(),
            "abbreviation": local.tzname(), "weekday": local.strftime("%A"), "unix_seconds": int(utc.timestamp())}
