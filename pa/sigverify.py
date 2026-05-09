import hashlib

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey


_HASH_OBJ = {
    "sha1":   hashes.SHA1,
    "sha224": hashes.SHA224,
    "sha256": hashes.SHA256,
    "sha384": hashes.SHA384,
    "sha512": hashes.SHA512,
}


def _hash_obj(name: str):
    key = name.lower().replace("-", "")
    cls = _HASH_OBJ.get(key)
    if cls is None:
        raise ValueError(f"Unsupported hash: {name}")
    return cls()


def _find_signing_cert(certs: list, si) -> x509.Certificate:
    sid = si["sid"]
    chosen = sid.chosen

    if sid.name == "issuer_and_serial_number":
        serial = int(chosen["serial_number"].native)
        for cert in certs:
            if cert.serial_number == serial:
                return cert

    elif sid.name == "subject_key_identifier":
        ski_val = bytes(chosen.native)
        for cert in certs:
            try:
                ext = cert.extensions.get_extension_for_oid(
                    x509.oid.ExtensionOID.SUBJECT_KEY_IDENTIFIER
                )
                if ext.value.digest == ski_val:
                    return cert
            except x509.ExtensionNotFound:
                pass

    if certs:
        return certs[0]

    raise ValueError("Cannot find signing certificate for signer info")


def verify_sod_signature(sd, certs: list, signer_info) -> dict:
    signing_cert = _find_signing_cert(certs, signer_info)

    digest_algo_name = signer_info["digest_algorithm"]["algorithm"].native

    signed_attrs = signer_info["signed_attrs"]

    msg_digest_stored = None
    for attr in signed_attrs:
        if attr["type"].dotted == "1.2.840.113549.1.9.4":
            msg_digest_stored = bytes(attr["values"][0].native)
            break

    if msg_digest_stored is None:
        raise ValueError("messageDigest signed attribute missing from SignerInfo")

    econtent_raw = sd["encap_content_info"]["content"].parsed.contents
    h = hashlib.new(digest_algo_name.lower().replace("-", ""))
    h.update(econtent_raw)
    econtent_digest = h.digest()
    digest_ok = econtent_digest == msg_digest_stored

    signed_attrs_bytes = b"\x31" + signed_attrs.dump()[1:]

    sig_bytes = bytes(signer_info["signature"].native)
    sig_algo_name = signer_info["signature_algorithm"]["algorithm"].native
    pub_key = signing_cert.public_key()

    try:
        if isinstance(pub_key, RSAPublicKey):
            if "pss" in sig_algo_name.lower():
                h_obj = _hash_obj(digest_algo_name)
                pub_key.verify(
                    sig_bytes,
                    signed_attrs_bytes,
                    padding.PSS(mgf=padding.MGF1(h_obj), salt_length=padding.PSS.AUTO),
                    _hash_obj(digest_algo_name),
                )
            else:
                pub_key.verify(
                    sig_bytes,
                    signed_attrs_bytes,
                    padding.PKCS1v15(),
                    _hash_obj(digest_algo_name),
                )
        elif isinstance(pub_key, EllipticCurvePublicKey):
            pub_key.verify(sig_bytes, signed_attrs_bytes, ec.ECDSA(_hash_obj(digest_algo_name)))
        else:
            raise ValueError(f"Unsupported public key type: {type(pub_key).__name__}")
        sig_valid = True
    except InvalidSignature:
        sig_valid = False

    return {
        "cert": signing_cert,
        "digest_ok": digest_ok,
        "sig_valid": sig_valid,
        "sig_algo": sig_algo_name,
        "digest_algo": digest_algo_name,
    }
