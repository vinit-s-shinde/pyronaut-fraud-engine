"""Built-in synthetic traffic generator with labeled fraud scenarios.

Pure Python stdlib only, so the same module is used by the HTTP API, pytest,
and the standalone benchmark script.
"""

import random
import time
from dataclasses import dataclass

from .domain import GeoPoint, Transaction
from .geo import haversine_km

WARMUP_TRANSACTIONS = 6
WARMUP_SPAN_SECONDS = 600.0
TRAFFIC_START_OFFSET_SECONDS = 900.0


@dataclass(frozen=True)
class City:
    name: str
    country: str
    lat: float
    lon: float

    def point(self) -> GeoPoint:
        return GeoPoint(self.lat, self.lon)


CITIES: tuple[City, ...] = (
    City("New York", "US", 40.7128, -74.0060),
    City("London", "GB", 51.5074, -0.1278),
    City("Berlin", "DE", 52.5200, 13.4050),
    City("Mumbai", "IN", 19.0760, 72.8777),
    City("Singapore", "SG", 1.3521, 103.8198),
    City("Sao Paulo", "BR", -23.5505, -46.6333),
    City("Toronto", "CA", 43.6532, -79.3832),
    City("Sydney", "AU", -33.8688, 151.2093),
    City("Lagos", "NG", 6.5244, 3.3792),
    City("Dubai", "AE", 25.2048, 55.2708),
    City("Tokyo", "JP", 35.6762, 139.6503),
)

NORMAL_MERCHANTS = (
    "grocery",
    "retail",
    "restaurant",
    "travel",
    "electronics",
    "pharmacy",
)

FRAUD_TYPES = ("velocity_burst", "impossible_travel", "amount_spike")


@dataclass
class Persona:
    index: int
    account_id: str
    card_hash: str
    ip: str
    city: City
    baseline_amount: float
    last_ts: float
    cooldown_until: float = 0.0


@dataclass
class SyntheticTransaction:
    transaction: Transaction
    is_fraud: bool
    fraud_type: str
    counted: bool
    burst_id: str = ""


def _personas(count: int, rng: random.Random, base_ts: float) -> list[Persona]:
    persona_count = max(4, min(80, count // 15 or 4))
    result: list[Persona] = []
    for index in range(persona_count):
        result.append(
            Persona(
                index=index,
                account_id=f"sim_acct_{index:04d}",
                card_hash=f"sim_card_{index:04d}",
                ip=f"198.18.{(index // 250) % 250}.{index % 250}",
                city=CITIES[index % len(CITIES)],
                baseline_amount=round(20.0 + rng.random() * 280.0, 2),
                last_ts=base_ts,
            )
        )
    return result


def _normal_amount(persona: Persona, rng: random.Random) -> float:
    # Slightly skewed around the persona baseline.
    factor = 0.7 + rng.random() * 0.6
    return round(max(1.0, persona.baseline_amount * factor), 2)


def _distant_city(current: City, rng: random.Random) -> City:
    candidates = [
        city
        for city in CITIES
        if haversine_km(current.point(), city.point()) >= 3000.0
    ]
    if not candidates:
        candidates = [city for city in CITIES if city is not current]
    return candidates[rng.randrange(len(candidates))]


def _tx(
    persona: Persona,
    sequence: int,
    kind: str,
    amount: float,
    city: City,
    ip: str,
    timestamp: float,
    is_fraud: bool,
    fraud_type: str,
    counted: bool,
    burst_id: str = "",
) -> SyntheticTransaction:
    if kind in ("velocity", "spike"):
        merchant = "crypto" if sequence % 3 == 0 else "gift_cards"
    else:
        merchant = NORMAL_MERCHANTS[sequence % len(NORMAL_MERCHANTS)]
    return SyntheticTransaction(
        transaction=Transaction(
            tx_id=f"sim_{kind}_{sequence:06d}",
            account_id=persona.account_id,
            amount=amount,
            card_hash=persona.card_hash,
            currency="USD",
            merchant_category=merchant,
            ip=ip,
            country=city.country,
            lat=city.lat,
            lon=city.lon,
            timestamp=round(timestamp, 3),
        ),
        is_fraud=is_fraud,
        fraud_type=fraud_type,
        counted=counted,
        burst_id=burst_id,
    )


def generate_stream(
    count: int = 300,
    fraud_ratio: float = 0.15,
    seed: int = 42,
) -> list[SyntheticTransaction]:
    """Generate a mixed stream of normal and labeled fraud transactions.

    Every persona gets a short history well before the live traffic so amount
    z-scores have a real baseline without polluting the 1-minute/5-minute
    windows when the labeled traffic starts. History events are scored by the
    engine but excluded from the accuracy labels.
    """

    rng = random.Random(seed)
    count = max(1, count)
    fraud_ratio = min(0.95, max(0.0, fraud_ratio))
    base_ts = time.time() - TRAFFIC_START_OFFSET_SECONDS
    personas = _personas(count, rng, base_ts)
    stream: list[SyntheticTransaction] = []
    sequence = 0

    # Baseline history: six normal transactions per persona, about ten
    # minutes before the live stream so it sits inside the 1h amount window
    # but outside the 5m velocity windows.
    warmup_start = base_ts - WARMUP_SPAN_SECONDS
    for persona in personas:
        persona.last_ts = warmup_start + persona.index * 0.5
        for _ in range(WARMUP_TRANSACTIONS):
            sequence += 1
            persona.last_ts += 2.0 + rng.random() * 8.0
            stream.append(
                _tx(
                    persona,
                    sequence,
                    "warmup",
                    _normal_amount(persona, rng),
                    persona.city,
                    persona.ip,
                    persona.last_ts,
                    False,
                    "normal",
                    False,
                )
            )

    fraud_weight = fraud_ratio / 3.0
    normal_weight = 1.0 - fraud_ratio

    for _ in range(count):
        persona = personas[rng.randrange(len(personas))]
        if persona.last_ts < base_ts:
            persona.last_ts = base_ts
        roll = rng.random()
        sequence += 1

        if roll < normal_weight:
            # Respect a post-burst cooldown so scoring labels stay meaningful.
            if persona.last_ts < persona.cooldown_until:
                persona.last_ts = persona.cooldown_until + 1.0 + rng.random() * 3.0
            persona.last_ts += 20.0 + rng.random() * 40.0
            stream.append(
                _tx(
                    persona,
                    sequence,
                    "normal",
                    _normal_amount(persona, rng),
                    persona.city,
                    persona.ip,
                    persona.last_ts,
                    False,
                    "normal",
                    True,
                )
            )
            continue

        fraud_band = (roll - normal_weight) / max(1e-9, fraud_ratio)
        if fraud_band < (1.0 / 3.0):
            # Velocity burst: 16-23 rapid micro-transactions from one card.
            burst_length = 16 + rng.randrange(8)
            burst_id = f"burst_velocity_{sequence:06d}"
            for _ in range(burst_length):
                sequence += 1
                persona.last_ts += 0.2 + rng.random() * 0.5
                stream.append(
                    _tx(
                        persona,
                        sequence,
                        "velocity",
                        round(0.5 + rng.random() * 2.5, 2),
                        persona.city,
                        persona.ip,
                        persona.last_ts,
                        True,
                        "velocity_burst",
                        True,
                        burst_id,
                    )
                )
            persona.cooldown_until = persona.last_ts + 180.0
        elif fraud_band < (2.0 / 3.0):
            # Impossible travel: a distant city seconds after the last event.
            destination = _distant_city(persona.city, rng)
            persona.last_ts += 1.0 + rng.random() * 2.0
            persona.ip = (
                f"203.0.{persona.index % 250}.{(persona.index * 7) % 250}"
            )
            stream.append(
                _tx(
                    persona,
                    sequence,
                    "travel",
                    _normal_amount(persona, rng),
                    destination,
                    persona.ip,
                    persona.last_ts,
                    True,
                    "impossible_travel",
                    True,
                    f"burst_travel_{sequence:06d}",
                )
            )
            persona.city = destination
            persona.cooldown_until = persona.last_ts + 60.0
        else:
            # Amount spike: 10x-20x the persona's baseline.
            persona.last_ts += 20.0 + rng.random() * 40.0
            multiplier = 10.0 + rng.random() * 10.0
            stream.append(
                _tx(
                    persona,
                    sequence,
                    "spike",
                    round(persona.baseline_amount * multiplier, 2),
                    persona.city,
                    persona.ip,
                    persona.last_ts,
                    True,
                    "amount_spike",
                    True,
                    f"burst_spike_{sequence:06d}",
                )
            )
            persona.cooldown_until = persona.last_ts + 120.0

    return stream
