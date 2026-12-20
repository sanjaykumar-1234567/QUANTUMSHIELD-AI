"""SHA-256 Merkle tree construction and inclusion proof verification."""

import hashlib


def _hash_leaf(data: bytes) -> str:
    return hashlib.sha256(b"\x00" + data).hexdigest()


def _hash_node(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def build_merkle_tree(data: bytes, chunk_size: int = 1024) -> dict[str, object]:
    """Split `data` into chunks, build a SHA-256 Merkle tree, and return root + proof for chunk 0."""
    if not data:
        chunks = [b""]
    else:
        chunks = [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]

    leaves = [_hash_leaf(c) for c in chunks]
    levels: list[list[str]] = [leaves]

    current = leaves
    while len(current) > 1:
        next_level: list[str] = []
        for i in range(0, len(current), 2):
            left = current[i]
            right = current[i + 1] if i + 1 < len(current) else left
            next_level.append(_hash_node(left, right))
        levels.append(next_level)
        current = next_level

    root = levels[-1][0]
    proof: list[dict[str, str]] = []
    idx = 0
    for lvl in levels[:-1]:
        is_right = idx % 2 == 1
        sibling_idx = idx - 1 if is_right else idx + 1
        sibling_hash = lvl[sibling_idx] if sibling_idx < len(lvl) else lvl[idx]
        proof.append({"position": "left" if is_right else "right", "hash": sibling_hash})
        idx //= 2

    return {
        "chunk_count": len(chunks),
        "leaf_0_hash": leaves[0],
        "merkle_root_hex": root,
        "proof_for_chunk_0": proof,
        "proof_verified": verify_merkle_proof(chunks[0], proof, root),
    }


def verify_merkle_proof(chunk: bytes, proof: list[dict[str, str]], expected_root_hex: str) -> bool:
    """Verify a Merkle inclusion proof for a single chunk."""
    cur = _hash_leaf(chunk)
    for step in proof:
        sib = step["hash"]
        if step["position"] == "left":
            cur = _hash_node(sib, cur)
        else:
            cur = _hash_node(cur, sib)
    return cur == expected_root_hex


def _digest_fn(hash_algorithm: str):
    up = hash_algorithm.strip().upper()
    if up in {"SHA-256", "SHA256"}:
        return hashlib.sha256
    if up in {"SHA3-256", "SHA3_256"}:
        return hashlib.sha3_256
    raise ValueError(f"Unsupported Merkle hash algorithm '{hash_algorithm}'.")


def build_batch_merkle_tree(
    items: list[bytes],
    *,
    hash_algorithm: str = "SHA-256",
) -> dict[str, object]:
    """Deterministic, domain-separated Merkle tree supporting empty, single, and odd leaf sets."""
    import time

    t0 = time.perf_counter_ns()
    fn = _digest_fn(hash_algorithm)

    if not items:
        empty_root = fn(b"\x02EMPTY_TREE").hexdigest()
        return {
            "hash_algorithm": hash_algorithm,
            "leaf_count": 0,
            "depth": 0,
            "root_hex": empty_root,
            "leaves": [],
            "levels": [[empty_root]],
            "build_ms": round((time.perf_counter_ns() - t0) / 1e6, 4),
            "odd_leaf_policy": "duplicate_last",
            "disclaimer": "Standalone Merkle trees verify inclusion only; they are not a complete trusted transparency system.",
        }

    leaves = [fn(b"\x00" + item).hexdigest() for item in items]
    levels: list[list[str]] = [leaves]
    cur = leaves
    while len(cur) > 1:
        nxt: list[str] = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if i + 1 < len(cur) else left
            nxt.append(fn(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest())
        levels.append(nxt)
        cur = nxt

    return {
        "hash_algorithm": hash_algorithm,
        "leaf_count": len(leaves),
        "depth": len(levels) - 1,
        "root_hex": levels[-1][0],
        "leaves": leaves,
        "levels": levels,
        "build_ms": round((time.perf_counter_ns() - t0) / 1e6, 4),
        "odd_leaf_policy": "duplicate_last",
        "disclaimer": "Standalone Merkle trees verify inclusion only; they are not a complete trusted transparency system.",
    }


def generate_batch_merkle_proof(levels: list[list[str]], leaf_index: int) -> list[dict[str, str]]:
    """Generate an inclusion proof path for `leaf_index` from precomputed Merkle `levels`."""
    if not levels or leaf_index < 0 or leaf_index >= len(levels[0]):
        raise ValueError(f"Invalid leaf_index {leaf_index}.")
    proof: list[dict[str, str]] = []
    idx = leaf_index
    for lvl in levels[:-1]:
        is_right = idx % 2 == 1
        sib_idx = idx - 1 if is_right else idx + 1
        sib_hash = lvl[sib_idx] if sib_idx < len(lvl) else lvl[idx]
        proof.append({"position": "left" if is_right else "right", "hash": sib_hash})
        idx //= 2
    return proof


def verify_batch_merkle_proof(
    leaf_data: bytes,
    proof: list[dict[str, str]],
    expected_root_hex: str,
    *,
    hash_algorithm: str = "SHA-256",
) -> bool:
    """Verify a domain-separated Merkle inclusion proof for `leaf_data`."""
    fn = _digest_fn(hash_algorithm)
    cur = fn(b"\x00" + leaf_data).hexdigest()
    try:
        for step in proof:
            sib = step["hash"]
            if step["position"] == "left":
                cur = fn(b"\x01" + bytes.fromhex(sib) + bytes.fromhex(cur)).hexdigest()
            elif step["position"] == "right":
                cur = fn(b"\x01" + bytes.fromhex(cur) + bytes.fromhex(sib)).hexdigest()
            else:
                return False
    except Exception:
        return False
    return cur == expected_root_hex
