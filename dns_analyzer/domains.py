"""Имена DNS для группировки запросов. См. docs/contract.md."""

import re

from tldextract import TLDExtract


_extract = TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)


def normalize_domain(name: str) -> str:
    """Проверить имя DNS и привести его к единому виду.

    Args:
        name: Имя с необязательной завершающей точкой.

    Returns:
        Имя в нижнем регистре без завершающей точки.

    Raises:
        ValueError: Передана не строка либо нарушены правила имени DNS.
    """
    if not isinstance(name, str):
        raise ValueError("Имя DNS должно быть строкой")
    name = name.removesuffix(".")
    if not name or len(name) > 253:
        raise ValueError("Имя DNS должно содержать от 1 до 253 символов")

    labels = name.split(".")
    for label in labels:
        if not label or len(label) > 63:
            raise ValueError("Метка DNS должна содержать от 1 до 63 символов")
        if re.fullmatch(r"[A-Za-z0-9_-]+", label) is None:
            raise ValueError("Недопустимые символы в метке DNS")
    return name.lower()


def split_domain(name: str) -> tuple[str, str]:
    """Выделить базовый домен по встроенному списку суффиксов.

    Args:
        name: Имя DNS с необязательной завершающей точкой.

    Returns:
        Пара базового домена и поддомена. Для неизвестной зоны базовым
        доменом служат последние две метки. Одиночная метка или целый
        суффикс становятся базовым доменом с пустым поддоменом.

    Raises:
        ValueError: Имя не соответствует правилам normalize_domain.
    """
    name = normalize_domain(name)
    domain = _extract(name)
    if domain.suffix:
        if not domain.domain:
            return name, ""
        return domain.domain + "." + domain.suffix, domain.subdomain

    labels = name.split(".")
    return ".".join(labels[-2:]), ".".join(labels[:-2])
