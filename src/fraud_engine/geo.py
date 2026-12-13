"""Pure-Python geographic helpers used by the impossible-travel rule."""

import math

from .domain import GeoPoint

EARTH_RADIUS_KM = 6371.0088


def haversine_km(origin: GeoPoint, destination: GeoPoint) -> float:
    """Great-circle distance between two points in kilometres."""

    lat1 = math.radians(origin.lat)
    lat2 = math.radians(destination.lat)
    delta_lat = lat2 - lat1
    delta_lon = math.radians(destination.lon - origin.lon)
    a = (
        math.sin(delta_lat / 2.0) ** 2
        + math.cos(lat1) * math.cos(lat2) * math.sin(delta_lon / 2.0) ** 2
    )
    return 2.0 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


def implied_speed_kmh(distance_km: float, elapsed_seconds: float) -> float:
    """Average speed needed to cover ``distance_km`` in ``elapsed_seconds``."""

    if elapsed_seconds <= 0.0:
        return float("inf") if distance_km > 0.0 else 0.0
    return distance_km / (elapsed_seconds / 3600.0)
