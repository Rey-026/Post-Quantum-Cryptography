from backend.hash_manager import calculate_sha256
from backend.key_manager import save_keypair, load_keypair

from backend.algorithms import mldsa, slhdsa, rsa, ecdsa


ALGORITHMS = {
    "ML-DSA-65": mldsa,
    "SLH-DSA-SHA2-128s": slhdsa,
    "RSA-2048": rsa,
    "ECDSA-P256": ecdsa
}


def keygen(algorithm: str):
    if algorithm not in ALGORITHMS:
        raise ValueError("Algoritma tidak didukung.")

    public_key, private_key = ALGORITHMS[algorithm].generate_keypair()

    save_keypair(algorithm, public_key, private_key)

    return public_key, private_key


def sign(document: bytes, algorithm: str) -> bytes:
    if algorithm not in ALGORITHMS:
        raise ValueError("Algoritma tidak didukung.")

    if not isinstance(document, bytes):
        raise TypeError("Dokumen harus berupa bytes.")

    _, private_key = load_keypair(algorithm)
    digest = calculate_sha256(document)

    return ALGORITHMS[algorithm].sign_document(digest, private_key)


def verify(document: bytes, signature: bytes, algorithm: str) -> bool:
    if algorithm not in ALGORITHMS:
        raise ValueError("Algoritma tidak didukung.")

    if not isinstance(document, bytes):
        raise TypeError("Dokumen harus berupa bytes.")

    try:
        public_key, _ = load_keypair(algorithm)
        digest = calculate_sha256(document)

        return ALGORITHMS[algorithm].verify_signature(
            digest,
            signature,
            public_key
        )
    except Exception:
        return False
