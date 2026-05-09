import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey


def _is_self_signed(cert: x509.Certificate) -> bool:
    return cert.subject == cert.issuer


def _verify_issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    pub = issuer.public_key()
    hash_algo = cert.signature_hash_algorithm
    try:
        if isinstance(pub, RSAPublicKey):
            pub.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), hash_algo)
        elif isinstance(pub, EllipticCurvePublicKey):
            pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hash_algo))
        else:
            return False
        return True
    except (InvalidSignature, Exception):
        return False


def build_chain(leaf: x509.Certificate, pool: list) -> list:
    chain = [leaf]
    current = leaf

    for _ in range(10):
        if _is_self_signed(current):
            break
        issuer = next(
            (c for c in pool if c.subject == current.issuer and c is not current),
            None,
        )
        if issuer is None:
            break
        chain.append(issuer)
        current = issuer

    return chain


def verify_chain(chain: list) -> list:
    now = datetime.datetime.now(tz=datetime.timezone.utc)
    results = []

    for i, cert in enumerate(chain):
        issues = []

        if now < cert.not_valid_before_utc:
            issues.append("not yet valid")
        if now > cert.not_valid_after_utc:
            issues.append("expired")

        if i + 1 < len(chain):
            if not _verify_issued_by(cert, chain[i + 1]):
                issues.append("signature invalid")
        elif _is_self_signed(cert):
            if not _verify_issued_by(cert, cert):
                issues.append("self-signature invalid")

        results.append({
            "cert": cert,
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "valid_from": cert.not_valid_before_utc,
            "valid_to": cert.not_valid_after_utc,
            "issues": issues,
            "ok": len(issues) == 0,
        })

    return results
