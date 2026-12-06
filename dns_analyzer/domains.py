"""Имена DNS для группировки запросов. См. docs/contract.md."""


def split_domain(name: str) -> tuple[str, str]:
    """Вернуть (базовый домен, поддомен) или вызвать ValueError для негодного имени."""
    raise NotImplementedError("Блок захвата ещё в разработке")
