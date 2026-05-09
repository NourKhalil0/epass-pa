from asn1crypto import cms, core, algos
from cryptography import x509
from cryptography.hazmat.backends import default_backend


LDSSO_OID = "2.23.136.1.1.1"


class DataGroupHash(core.Sequence):
    _fields = [
        ("data_group_number", core.Integer),
        ("data_group_hash_value", core.OctetString),
    ]


class DataGroupHashList(core.SequenceOf):
    _child_spec = DataGroupHash


class LDSSecurityObject(core.Sequence):
    _fields = [
        ("version", core.Integer),
        ("hash_algorithm", algos.DigestAlgorithm),
        ("data_group_hash_values", DataGroupHashList),
    ]


def _strip_tag77(data: bytes) -> bytes:
    if len(data) < 2:
        return data
    if data[0] == 0x77:
        pos = 1
        if data[pos] & 0x80:
            n = data[pos] & 0x7F
            pos += 1 + n
        else:
            pos += 1
        return data[pos:]
    return data


def parse_sod(data: bytes) -> dict:
    raw = _strip_tag77(data)

    ci = cms.ContentInfo.load(raw)
    if ci["content_type"].dotted != "1.2.840.113549.1.7.2":
        raise ValueError(f"Expected SignedData OID, got {ci['content_type'].dotted}")

    sd = ci["content"].parsed

    certs = []
    if "certificates" in sd and sd["certificates"].native is not None:
        for cc in sd["certificates"]:
            try:
                cert_bytes = cc.chosen.dump()
                certs.append(x509.load_der_x509_certificate(cert_bytes, default_backend()))
            except Exception:
                pass

    si_set = sd["signer_infos"]
    if len(si_set) == 0:
        raise ValueError("No signer infos found in SOD")
    si = si_set[0]

    ecinfo = sd["encap_content_info"]
    if ecinfo["content_type"].dotted != LDSSO_OID:
        raise ValueError(f"Unexpected eContentType: {ecinfo['content_type'].dotted}")

    ec_raw = ecinfo["content"].parsed.contents
    ldsso = LDSSecurityObject.load(ec_raw)

    hash_algo = ldsso["hash_algorithm"]["algorithm"].native

    dg_hashes: dict[int, bytes] = {}
    for dgh in ldsso["data_group_hash_values"]:
        num = int(dgh["data_group_number"].native)
        val = bytes(dgh["data_group_hash_value"].native)
        dg_hashes[num] = val

    return {
        "signed_data": sd,
        "certs": certs,
        "signer_info": si,
        "ldsso": ldsso,
        "hash_algo": hash_algo,
        "dg_hashes": dg_hashes,
        "econtent_raw": ec_raw,
    }
