import re

from tldextract import TLDExtract


_extract = TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)


def normalize_domain(name: str) -> str:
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
    name = normalize_domain(name)
    domain = _extract(name)
    if domain.suffix:
        if not domain.domain:
            return name, ""
        return domain.domain + "." + domain.suffix, domain.subdomain

    labels = name.split(".")
    return ".".join(labels[-2:]), ".".join(labels[:-2])
