"""
QUANTUMSHIELD - FILE ENCRYPTION MODULE (Phase 2)

Independent operations:
    keygen   - generate ML-KEM-768 and ML-DSA-65 key pairs (saved in ./keys)
    encrypt  - ML-KEM -> HKDF -> AES-256-GCM, then sign with ML-DSA-65
    verify   - verify the ML-DSA-65 signature of a .qsafe package
    decrypt  - verify first, then decapsulate, derive key, authenticate, decrypt
    demo     - runs the whole sequence plus an in-memory tampering demonstration

Command line:
    python file_encryption.py --operation keygen
    python file_encryption.py <file> --operation encrypt
    python file_encryption.py <file or .qsafe> --operation verify
    python file_encryption.py <file or .qsafe> --operation decrypt
    python file_encryption.py <file> --operation demo

Package layout (QSAFE2):
    MAGIC(6) | ext_len(1) | ext | KEM ciphertext(1088) | salt(16) | nonce(12)
    | AES-GCM ciphertext + tag | ML-DSA-65 signature
The whole header (everything before the ciphertext) is AES-GCM associated
data, and the signature covers everything except the signature itself.
"""

import argparse
import os
import sys
from pathlib import Path

from pqcrypto.kem import ml_kem_768 as kem
from pqcrypto.sign import ml_dsa_65 as signature

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

PROJECT_FOLDER = Path(__file__).resolve().parent
KEY_FOLDER = PROJECT_FOLDER / "keys"

MAGIC = b"QSAFE2"
KEM_CIPHERTEXT_SIZE = 1088
SALT_SIZE = 16
NONCE_SIZE = 12
GCM_TAG_SIZE = 16
INFO = b"QuantumShield file encryption v2"

KEY_FILES = {
    "sign_public": KEY_FOLDER / "alice_mldsa65_public.key",
    "sign_private": KEY_FOLDER / "alice_mldsa65_private.key",
    "kem_public": KEY_FOLDER / "bob_mlkem768_public.key",
    "kem_private": KEY_FOLDER / "bob_mlkem768_private.key",
}


def set_key_folder(folder):
    """Point every key operation at another folder (used by the validation
    suite so that tests never touch the real keys)."""
    global KEY_FOLDER
    KEY_FOLDER = Path(folder)
    KEY_FILES["sign_public"] = KEY_FOLDER / "alice_mldsa65_public.key"
    KEY_FILES["sign_private"] = KEY_FOLDER / "alice_mldsa65_private.key"
    KEY_FILES["kem_public"] = KEY_FOLDER / "bob_mlkem768_public.key"
    KEY_FILES["kem_private"] = KEY_FOLDER / "bob_mlkem768_private.key"


class QuantumShieldError(Exception):
    """A readable, user-facing failure."""


# ==========================================
# KEY MANAGEMENT
# ==========================================

def generate_keys():
    KEY_FOLDER.mkdir(exist_ok=True)
    sign_public, sign_private = signature.keygen()
    kem_public, kem_private = kem.keygen()

    KEY_FILES["sign_public"].write_bytes(sign_public)
    KEY_FILES["sign_private"].write_bytes(sign_private)
    KEY_FILES["kem_public"].write_bytes(kem_public)
    KEY_FILES["kem_private"].write_bytes(kem_private)


def keys_exist():
    return all(path.exists() for path in KEY_FILES.values())


def load_key(name):
    path = KEY_FILES[name]
    if not path.exists():
        raise QuantumShieldError(
            f"Key file '{path.name}' not found. Run Key Generation first."
        )
    return path.read_bytes()


# ==========================================
# PACKAGE HELPERS
# ==========================================

def derive_aes_key(shared_secret, salt):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=INFO,
    ).derive(shared_secret)


def parse_package(data):
    """Split a .qsafe package into its parts and byte regions."""
    sig_size = signature.SIGNATURE_SIZE
    minimum = (len(MAGIC) + 1 + KEM_CIPHERTEXT_SIZE + SALT_SIZE
               + NONCE_SIZE + GCM_TAG_SIZE + sig_size)

    if len(data) < minimum:
        raise QuantumShieldError("Package is too short or corrupted.")
    if data[:len(MAGIC)] != MAGIC:
        raise QuantumShieldError("Invalid QuantumShield file format.")

    pos = len(MAGIC)
    ext_len = data[pos]
    pos += 1
    ext_start = pos
    pos += ext_len

    if len(data) < pos + KEM_CIPHERTEXT_SIZE + SALT_SIZE + NONCE_SIZE \
            + GCM_TAG_SIZE + sig_size:
        raise QuantumShieldError("Package header is corrupted.")

    kem_start = pos
    pos += KEM_CIPHERTEXT_SIZE
    salt_start = pos
    pos += SALT_SIZE
    nonce_start = pos
    pos += NONCE_SIZE
    ct_start = pos
    sig_start = len(data) - sig_size

    return {
        "ext": data[ext_start:ext_start + ext_len],
        "kem_ciphertext": data[kem_start:salt_start],
        "salt": data[salt_start:nonce_start],
        "nonce": data[nonce_start:ct_start],
        "aad": data[:ct_start],
        "ciphertext": data[ct_start:sig_start],
        "signed_part": data[:sig_start],
        "signature": data[sig_start:],
        # (name, start, end) - used by the Phase 3 tampering editor
        "regions": [
            ("Header (magic + extension)", 0, kem_start),
            ("ML-KEM ciphertext", kem_start, salt_start),
            ("HKDF salt", salt_start, nonce_start),
            ("AES-GCM nonce", nonce_start, ct_start),
            ("AES-GCM ciphertext + tag", ct_start, sig_start),
            ("ML-DSA-65 signature", sig_start, len(data)),
        ],
    }


def safe_extension(raw):
    try:
        ext = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    if ext.startswith(".") and all(c.isalnum() or c == "." for c in ext):
        return ext
    return ""


def signature_is_valid(parts, public_key):
    try:
        result = signature.verify(public_key, parts["signed_part"],
                                  parts["signature"])
    except Exception:
        return False
    return result is not False


def authentication_is_valid(parts, kem_private_key):
    """Decapsulate + AES-GCM authenticate. Returns plaintext or None."""
    try:
        secret = kem.decaps(kem_private_key, parts["kem_ciphertext"])
        key = derive_aes_key(secret, parts["salt"])
        return AESGCM(key).decrypt(parts["nonce"], parts["ciphertext"],
                                   parts["aad"])
    except (InvalidTag, Exception):
        return None


def independent_checks(data):
    """Run BOTH checks without short-circuiting (used for comparisons)."""
    parts = parse_package(data)
    sig_ok = signature_is_valid(parts, load_key("sign_public"))
    plaintext = authentication_is_valid(parts, load_key("kem_private"))
    return sig_ok, plaintext is not None


def resolve_package(path):
    if path.suffix == ".qsafe":
        package = path
    else:
        package = path.with_name(path.stem + ".qsafe")
    if not package.exists():
        raise QuantumShieldError(
            f"Encrypted package '{package.name}' not found. Encrypt the file first."
        )
    return package


def require_file(path):
    if path is None:
        raise QuantumShieldError("No file was provided.")
    if not path.exists():
        raise QuantumShieldError(f"File '{path.name}' was not found.")


# ==========================================
# OPERATIONS
# ==========================================

def op_keygen():
    print("[KEYGEN] Generating ML-DSA-65 signing keys (Alice)...")
    print("[KEYGEN] Generating ML-KEM-768 keys (Bob)...")
    generate_keys()
    print(f"[KEYGEN] Keys saved in folder: {KEY_FOLDER.name}/")
    print("[KEYGEN] NOTE: packages created with older keys can no longer "
          "be decrypted or verified.")
    return "Key pairs generated and saved successfully."


def op_encrypt(path):
    require_file(path)
    if path.suffix == ".qsafe":
        raise QuantumShieldError("Select the original file, not a .qsafe package.")

    sign_private = load_key("sign_private")
    kem_public = load_key("kem_public")

    original = path.read_bytes()
    print(f"[1] Original file loaded: {len(original)} bytes")

    kem_ciphertext, shared_secret = kem.encaps(kem_public)
    print("[2] ML-KEM-768: shared secret established.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    aes_key = derive_aes_key(shared_secret, salt)
    print("[3] HKDF-SHA-256: AES-256 key derived.")

    ext = path.suffix.encode("utf-8")[:255]
    header = (MAGIC + bytes([len(ext)]) + ext
              + kem_ciphertext + salt + nonce)

    ciphertext = AESGCM(aes_key).encrypt(nonce, original, header)
    print("[4] AES-256-GCM: file encrypted (header authenticated).")

    package = header + ciphertext
    sig = signature.sign(sign_private, package)
    print("[5] ML-DSA-65: encrypted package signed.")

    output = path.with_name(path.stem + ".qsafe")
    output.write_bytes(package + sig)
    print(f"[6] Saved: {output.name}")
    return f"File encrypted, signed and saved as {output.name}."


def op_verify(path):
    require_file(path)
    package = resolve_package(path)
    parts = parse_package(package.read_bytes())

    print(f"[1] Package loaded: {package.name}")
    if signature_is_valid(parts, load_key("sign_public")):
        print("[2] ML-DSA-65 signature is VALID for Alice's public key.")
        return "Signature valid: package is authentic and unmodified."

    print("[2] ML-DSA-65 signature is INVALID.")
    raise QuantumShieldError(
        "Signature invalid: package was modified or signed by a different key."
    )


def op_decrypt(path):
    require_file(path)
    package = resolve_package(path)
    parts = parse_package(package.read_bytes())
    print(f"[1] Package loaded: {package.name}")

    if not signature_is_valid(parts, load_key("sign_public")):
        print("[2] Signature INVALID - package rejected before decryption.")
        raise QuantumShieldError(
            "Signature invalid: package rejected, nothing was decrypted."
        )
    print("[2] Signature verified.")

    plaintext = authentication_is_valid(parts, load_key("kem_private"))
    if plaintext is None:
        print("[3] ML-KEM / AES-GCM authentication FAILED.")
        raise QuantumShieldError(
            "Authentication failed: wrong ML-KEM key or modified protected data."
        )
    print("[3] ML-KEM decapsulation + HKDF key derivation done.")
    print("[4] AES-256-GCM authentication tag verified.")

    ext = safe_extension(parts["ext"])
    output = package.with_name(package.stem + "_decrypted" + ext)
    output.write_bytes(plaintext)
    print(f"[5] Recovered file saved: {output.name}")
    return f"File authenticated, decrypted and saved as {output.name}."


def op_demo(path):
    require_file(path)

    if not keys_exist():
        print("[0] No keys found - generating them first.")
        generate_keys()
    else:
        print("[0] Existing keys loaded.")

    print("\n--- ENCRYPT ---")
    op_encrypt(path)

    package = path.with_name(path.stem + ".qsafe")
    print("\n--- VERIFY SIGNATURE ---")
    op_verify(package)

    print("\n--- DECRYPT ---")
    op_decrypt(package)

    recovered = package.with_name(package.stem + "_decrypted" + path.suffix)
    if recovered.read_bytes() != path.read_bytes():
        raise QuantumShieldError("Recovered file does not match the original!")
    print("\nSUCCESS: Original and decrypted files match.")

    print("\n--- TAMPERING DEMONSTRATION (in memory, no files changed) ---")
    data = package.read_bytes()
    parts = parse_package(data)
    regions = {name: (s, e) for name, s, e in parts["regions"]}

    for label, region in [("AES-GCM ciphertext", "AES-GCM ciphertext + tag"),
                          ("ML-DSA-65 signature", "ML-DSA-65 signature")]:
        start, _ = regions[region]
        modified = bytearray(data)
        modified[start] ^= 1
        sig_ok, gcm_ok = independent_checks(bytes(modified))
        print(f"One byte changed in the {label}:")
        print(f"   ML-DSA signature : {'valid' if sig_ok else 'INVALID (detected)'}")
        print(f"   AES-GCM check    : {'passed' if gcm_ok else 'FAILED (detected)'}")

    return "Full encryption, verification, decryption and tamper demo completed."


# ==========================================
# TAMPERING & COMPARISON (Phase 3)
# ==========================================

def analyze_package(data):
    """Run every security check on raw package bytes, independently.

    Each value is (passed, detail). passed is True, False, or None (not run).
    """
    try:
        parts = parse_package(data)
    except QuantumShieldError as error:
        not_run = "Not run: package rejected at the format check."
        return {
            "format": (False, str(error)),
            "signature": (None, not_run),
            "authentication": (None, not_run),
        }

    sig_ok = signature_is_valid(parts, load_key("sign_public"))
    plaintext = authentication_is_valid(parts, load_key("kem_private"))
    auth_ok = plaintext is not None

    return {
        "format": (True, "Package structure is valid."),
        "signature": (sig_ok, "ML-DSA-65 signature is valid." if sig_ok
                      else "ML-DSA-65 signature is invalid."),
        "authentication": (auth_ok, "AES-GCM tag verified." if auth_ok
                           else "AES-GCM authentication failed."),
    }


def compare_packages(original, modified, regions):
    """Compare an original package with a modified copy."""
    changed_regions = [
        name for name, start, end in regions
        if original[start:end] != modified[start:end]
    ]
    changed_bytes = (sum(1 for a, b in zip(original, modified) if a != b)
                     + abs(len(original) - len(modified)))
    return {
        "original": analyze_package(original),
        "modified": analyze_package(modified),
        "changed_regions": changed_regions,
        "changed_bytes": changed_bytes,
    }


# ==========================================
# COMMAND LINE ENTRY POINT
# ==========================================

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("file", nargs="?")
    parser.add_argument("--operation", default="demo",
                        choices=["keygen", "encrypt", "verify", "decrypt", "demo"])
    args = parser.parse_args()

    path = Path(args.file) if args.file else None

    try:
        if args.operation == "keygen":
            result = op_keygen()
        elif args.operation == "encrypt":
            result = op_encrypt(path)
        elif args.operation == "verify":
            result = op_verify(path)
        elif args.operation == "decrypt":
            result = op_decrypt(path)
        else:
            result = op_demo(path)
    except QuantumShieldError as error:
        print(f"RESULT: {error}")
        return 1
    except Exception as error:
        print(f"RESULT: Unexpected error: {error}")
        return 1

    print(f"RESULT: {result}")
    return 0


if __name__ == "__main__":
    sys.exit(main())