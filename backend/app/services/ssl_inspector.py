import asyncio
import socket
import ssl
from datetime import datetime, timezone
from cryptography import x509
from cryptography.x509.oid import ExtensionOID
from app.schemas.threat_intel import SSLCertResult


def _sync_inspect_ssl(hostname: str, port: int = 443) -> SSLCertResult:
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)

        cert = x509.load_der_x509_certificate(der_cert)
        now = datetime.now(timezone.utc)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc

        issuer_str = cert.issuer.rfc4514_string()
        subject_str = cert.subject.rfc4514_string()
        is_self_signed = issuer_str == subject_str

        try:
            san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            san_list = san_ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            san_list = []

        is_time_valid = not_before <= now <= not_after
        is_valid = is_time_valid and not is_self_signed

        return SSLCertResult(
            hostname=hostname,
            is_valid=is_valid,
            issuer=issuer_str,
            subject=subject_str,
            san_list=san_list[:15],
            valid_from=not_before.isoformat(),
            valid_until=not_after.isoformat(),
            is_self_signed=is_self_signed,
        )
    except Exception as exc:
        return SSLCertResult(
            hostname=hostname,
            is_valid=False,
            error=f"SSL inspection failed: {str(exc)}",
        )


async def inspect_ssl_cert(hostname: str) -> SSLCertResult:
    return await asyncio.to_thread(_sync_inspect_ssl, hostname)