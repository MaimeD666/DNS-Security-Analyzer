"""Данные, которыми обмениваются модули. Время отсчитывается от старта захвата."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Query:
    elapsed: float
    client_ip: str
    base_domain: str
    subdomain: str
    qtype: int


@dataclass(frozen=True)
class Tick:
    elapsed: float


@dataclass(frozen=True)
class FeatureVector:
    query_count: int
    unique_ratio: float
    mean_length: float
    txt_ratio: float


@dataclass(frozen=True)
class Window:
    start: int
    end: int
    client_ip: str
    base_domain: str
    features: FeatureVector


@dataclass(frozen=True)
class Verdict:
    window: Window
    score: float
    suspicious: bool
