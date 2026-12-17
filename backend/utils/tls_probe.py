"""
One verifying TLS handshake per host, shared by the certificate checks.

"SSL Certificate Check" and "SSL Certificate Hostname Mismatch" both need the
outcome of a standard (browser-like) verification against port 443. Within an
engine batch the first module to ask performs the handshake and the other
reuses it (see backend.utils.parallel.memoized).
"""
from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urlparse

from backend.utils.parallel import memoized

HANDSHAKE_TIMEOUT = 5
HOSTNAME_MISMATCH_CODES = (62, 64)  # X509_V_ERR_HOSTNAME_MISMATCH / IP_ADDRESS_MISMATCH
EXPIRED_CODE = 10  # X509_V_ERR_CERT_HAS_EXPIRED


@dataclass(frozen=True, slots=True)
class HandshakeOutcome:
    # Parsed peer certificate. Present when the chain verified, including when
    # only the hostname check failed (the certificate is then read again
    # without the name check so its dates are still known).
    cert: dict | None = None
    verify_code: int | None = None
    verify_message: str | None = None
    # Any failure other than certificate verification: timeout, DNS, handshake.
    error: Exception | None = None

    @property
    def hostname_mismatch(self) -> bool:
        return self.verify_code in HOSTNAME_MISMATCH_CODES


def sanitize(domain: str) -> str:
    """Bare host from a target string (no scheme, path or port)."""
    domain = (domain or "").strip()
    if domain.startswith(("http://", "https://")):
        domain = urlparse(domain).netloc
    domain = domain.split("/")[0]
    if ":" in domain:
        domain = domain.split(":")[0]
    return domain


def _peer_cert(host: str, port: int, context: ssl.SSLContext) -> dict:
    with socket.create_connection((host, port), timeout=HANDSHAKE_TIMEOUT) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            return ssock.getpeercert()


def _handshake(host: str, port: int) -> HandshakeOutcome:
    try:
        return HandshakeOutcome(cert=_peer_cert(host, port, ssl.create_default_context()))
    except ssl.SSLCertVerificationError as exc:
        cert = None
        if exc.verify_code in HOSTNAME_MISMATCH_CODES:
            # The chain is trusted; only the name is wrong. Read the
            # certificate once more without the name check to learn its dates.
            try:
                context = ssl.create_default_context()
                context.check_hostname = False
                cert = _peer_cert(host, port, context) or None
            except Exception:
                cert = None
        return HandshakeOutcome(cert=cert, verify_code=exc.verify_code, verify_message=exc.verify_message)
    except Exception as exc:
        return HandshakeOutcome(error=exc)


def inspect_tls(host: str, port: int = 443) -> HandshakeOutcome:
    return memoized(("tls", host, port), lambda: _handshake(host, port))
