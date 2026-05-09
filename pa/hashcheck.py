import hashlib


_ALGO_MAP = {
    "sha1": "sha1",
    "sha224": "sha224",
    "sha256": "sha256",
    "sha384": "sha384",
    "sha512": "sha512",
}


def _normalise_algo(name: str) -> str:
    key = name.lower().replace("-", "")
    algo = _ALGO_MAP.get(key)
    if not algo:
        raise ValueError(f"Unsupported hash algorithm: {name}")
    return algo


def _digest(data: bytes, algo: str) -> bytes:
    h = hashlib.new(_normalise_algo(algo))
    h.update(data)
    return h.digest()


def verify_dg_hashes(dg_hashes: dict, hash_algo: str, dg_files: dict) -> list:
    results = []
    for dg_num, expected in sorted(dg_hashes.items()):
        if dg_num not in dg_files:
            results.append({"dg": dg_num, "status": "missing", "match": None})
            continue
        computed = _digest(dg_files[dg_num], hash_algo)
        match = computed == expected
        results.append({
            "dg": dg_num,
            "status": "ok" if match else "mismatch",
            "match": match,
            "expected": expected.hex(),
            "computed": computed.hex(),
        })
    return results
