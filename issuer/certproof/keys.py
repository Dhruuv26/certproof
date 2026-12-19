"""Encrypted key files: scrypt -> XSalsa20-Poly1305 (libsodium secretbox). Holds a 32-byte Ed25519 seed."""
import hashlib, json, os, pathlib

from nacl.exceptions import CryptoError
from nacl.secret import SecretBox

KDF_N = 2 ** 15  # ~100 ms; tests lower this


class KeyFileError(ValueError):
    pass


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=256 * 1024 * 1024)


def save_seed(path, seed: bytes, passphrase: str, n: int = None) -> None:
    n = n or KDF_N
    if len(seed) != 32 or not passphrase:
        raise KeyFileError("need a 32-byte seed and a non-empty passphrase")
    salt = os.urandom(16)
    box = SecretBox(_derive(passphrase, salt, n, 8, 1)).encrypt(seed)
    data = {"v": 1, "kdf": "scrypt", "n": n, "r": 8, "p": 1, "salt": salt.hex(), "box": bytes(box).hex()}
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never overwrite a key
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)


def load_seed(path, passphrase: str) -> bytes:
    d = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if d.get("v") != 1 or d.get("kdf") != "scrypt":
        raise KeyFileError("unsupported key file")
    try:
        return SecretBox(_derive(passphrase, bytes.fromhex(d["salt"]), d["n"], d["r"], d["p"])).decrypt(bytes.fromhex(d["box"]))
    except CryptoError as e:
        raise KeyFileError("wrong passphrase or damaged key file") from e
