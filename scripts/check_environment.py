"""Проверка Python и библиотек захвата без открытия интерфейса."""

import sys
from importlib.metadata import version


def main() -> int:
    if sys.version_info[:2] != (3, 12):
        print("Требуется Python 3.12", file=sys.stderr)
        return 2

    from scapy.layers.dns import DNS, DNSQR
    from tldextract import TLDExtract

    query = DNS(rd=1, qd=DNSQR(qname="a.example.co.uk"))
    assert DNS(bytes(query)).qd[0].qname == b"a.example.co.uk."
    split = TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
    assert split("a.example.co.uk").domain == "example"
    print(f"Python {sys.version.split()[0]}, Scapy {version('scapy')}, tldextract {version('tldextract')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
