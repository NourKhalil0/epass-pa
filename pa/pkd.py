import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def _pub_der(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def load_csca_store(path: str) -> list:
    store: list[x509.Certificate] = []
    p = Path(path)

    if p.is_file():
        raw = p.read_bytes()
        if b"CERTIFICATE" in raw:
            for pem_block in re.findall(
                rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", raw, re.DOTALL
            ):
                try:
                    store.append(x509.load_pem_x509_certificate(pem_block, default_backend()))
                except Exception:
                    pass
        else:
            try:
                store.append(x509.load_der_x509_certificate(raw, default_backend()))
            except Exception:
                pass
        return store

    if p.is_dir():
        for ext in ("*.cer", "*.der", "*.crt", "*.pem"):
            for f in p.glob(f"**/{ext}"):
                raw = f.read_bytes()
                try:
                    if b"CERTIFICATE" in raw:
                        store.append(x509.load_pem_x509_certificate(raw, default_backend()))
                    else:
                        store.append(x509.load_der_x509_certificate(raw, default_backend()))
                except Exception:
                    pass

    return store


def check_pkd(csca: x509.Certificate, store: list) -> dict:
    csca_pub = _pub_der(csca)
    for trusted in store:
        if trusted.subject != csca.subject:
            continue
        if _pub_der(trusted) == csca_pub:
            return {"found": True, "trusted_cert": trusted}
    return {"found": False}
