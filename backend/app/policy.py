import os

from .scanners.nmap import split_address

DENIED_HOST = "This server only scans approved demo targets"


def host_allowed(address: str) -> bool:
    try:
        host, _ = split_address(address)
    except ValueError:
        return False
    hosts = os.environ.get("ALLOWED_TARGET_HOSTS", "").split(",")
    return bool(host) and any(host == entry.strip().lower() for entry in hosts)
