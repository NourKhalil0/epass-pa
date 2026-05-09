import ssl
import urllib.request

from cryptography import x509
from cryptography.hazmat.backends import default_backend


def _crl_urls(cert: x509.Certificate) -> list:
    try:
        ext = cert.extensions.get_extension_for_oid(
            x509.oid.ExtensionOID.CRL_DISTRIBUTION_POINTS
        )
        urls = []
        for dp in ext.value:
            if dp.full_name:
                for name in dp.full_name:
                    val = getattr(name, "value", None)
                    if val and val.startswith("http"):
                        urls.append(val)
        return urls
    except x509.ExtensionNotFound:
        return []


def _fetch_crl(url: str) -> x509.CertificateRevocationList:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(url, timeout=10, context=ctx) as r:
        raw = r.read()
    try:
        return x509.load_der_x509_crl(raw, default_backend())
    except Exception:
        return x509.load_pem_x509_crl(raw, default_backend())


def check_crl(cert: x509.Certificate, issuer_cert: x509.Certificate) -> dict:
    urls = _crl_urls(cert)
    if not urls:
        return {"checked": False, "reason": "no CRL distribution points in certificate"}

    last_error = None
    for url in urls:
        try:
            crl = _fetch_crl(url)
            revoked = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
            return {
                "checked": True,
                "url": url,
                "revoked": revoked is not None,
                "revocation_date": revoked.revocation_date_utc if revoked else None,
            }
        except Exception as e:
            last_error = e

    return {"checked": False, "reason": f"all CRL endpoints failed ({last_error})"}
