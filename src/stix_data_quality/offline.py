"""Offline guard: internet sockets and DNS are disabled before any dependency loads."""

import socket


# --------------------------------------------------------------------------
# Offline guard: this tool never needs the network. Internet sockets and DNS
# lookups are disabled for this process and its workers *before* any
# dependency is imported, so no library can send data or resolve names.
# Local inter-process pipes/Unix sockets (used by the worker pool) still work.
# --------------------------------------------------------------------------

class NetworkDisabledError(RuntimeError):
    """Raised when anything in this process tries to use the network."""


def _network_blocked(*_args, **_kwargs):
    raise NetworkDisabledError(
        "Network access is disabled: stix-data-quality works fully offline")


class _OfflineSocket(socket.socket):
    def __init__(self, family=-1, type=-1, proto=-1, fileno=None):
        if fileno is None and family in (-1, socket.AF_INET, socket.AF_INET6):
            _network_blocked()
        super().__init__(family, type, proto, fileno)


def disable_network():
    socket.socket = _OfflineSocket
    for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex",
                 "gethostbyaddr", "getnameinfo"):
        setattr(socket, name, _network_blocked)


disable_network()
