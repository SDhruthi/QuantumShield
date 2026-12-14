"""
QUANTUMSHIELD - SECURITY VALIDATION SUITE (Phase 4)

Runs automated checks in six categories. Everything happens in a temporary
folder with temporary keys: your real files and your ./keys folder are never
touched.

Usage:  python security_validation.py      (prints one line of JSON)
"""

import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import file_encryption as fe

ENC = "Encryption validation"
DEC = "Decryption validation"
SIG = "Signature validation"
INT = "Integrity validation"
KEY = "Key validation"
ERR = "Error handling"

MARKER = b"QUANTUMSHIELD-VALIDATION-PLAINTEXT-MARKER"
CHECK_LABELS = (("format", "format check"),
                ("signature", "ML-DSA signature"),
                ("authentication", "AES-GCM authentication"))


def quiet(function, *args):
    with contextlib.redirect_stdout(io.StringIO()):
        return function(*args)


def attempt(function, *args):
    """Returns (status, value): ok | rejected (clean error) | crash."""
    try:
        return "ok", quiet(function, *args)
    except fe.QuantumShieldError as error:
        return "rejected", str(error)
    except Exception as error:
        return "crash", f"{type(error).__name__}: {error}"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_all():
    results = []
    work = Path(tempfile.mkdtemp(prefix="qs_validation_"))
    original_key_folder = fe.KEY_FOLDER

    def check(category, name, expected, test):
        try:
            passed, actual = test()
        except Exception as error:
            passed, actual = False, f"Test crashed: {type(error).__name__}: {error}"
        results.append({"category": category, "name": name,
                        "expected": expected, "actual": actual,
                        "passed": bool(passed)})

    def rejected_cleanly(status_value):
        status, value = status_value
        if status == "rejected":
            return True, f"Rejected cleanly: {value}"
        return False, f"Not rejected cleanly ({status}: {value})"

    try:
        keys_a, keys_b, keys_c = work / "keys_a", work / "keys_b", work / "keys_c"

        text_file = work / "message.txt"
        text_file.write_bytes(MARKER + b"\n"
                              + b"The quick brown fox jumps over the lazy dog.\n" * 20)
        bin_file = work / "photo.bin"
        bin_file.write_bytes(os.urandom(4096))
        empty_file = work / "empty.dat"
        empty_file.write_bytes(b"")

        text_pkg = work / "message.qsafe"
        snap = {}

        # ------------------------------------------------ ENCRYPTION
        fe.set_key_folder(keys_a)

        def t_keys():
            quiet(fe.generate_keys)
            made = [p for p in fe.KEY_FILES.values()
                    if p.exists() and p.stat().st_size > 0]
            return len(made) == 4, f"{len(made)} non-empty key files created"
        check(ENC, "Key generation creates all four key files",
              "4 non-empty key files (ML-KEM and ML-DSA pairs)", t_keys)

        def t_encrypt():
            status, value = attempt(fe.op_encrypt, text_file)
            if status == "ok" and text_pkg.exists():
                snap["pkg1"] = text_pkg.read_bytes()
                return True, f"message.qsafe created ({len(snap['pkg1'])} bytes)"
            return False, f"{status}: {value}"
        check(ENC, "Encrypting a file creates a .qsafe package",
              "message.qsafe is created", t_encrypt)

        check(ENC, "Encrypted package does not contain the plaintext",
              "Known plaintext marker is absent from the package",
              lambda: (MARKER not in snap["pkg1"],
                       "Marker not found in package" if MARKER not in snap["pkg1"]
                       else "Marker FOUND in package"))

        def t_fresh():
            status, value = attempt(fe.op_encrypt, text_file)
            second = text_pkg.read_bytes()
            differing = sum(1 for a, b in zip(snap["pkg1"], second) if a != b)
            return (status == "ok" and differing > 0,
                    f"Two encryptions of the same file differ in {differing} bytes")
        check(ENC, "Each encryption uses fresh randomness",
              "Encrypting the same file twice gives different packages", t_fresh)

        # ------------------------------------------------ DECRYPTION
        def t_roundtrip(source, package, recovered):
            def test():
                if not package.exists():
                    status, value = attempt(fe.op_encrypt, source)
                    if status != "ok":
                        return False, f"Encrypt failed: {value}"
                status, value = attempt(fe.op_decrypt, package)
                if status != "ok" or not recovered.exists():
                    return False, f"{status}: {value}"
                same = sha256(recovered) == sha256(source)
                return same, (f"{recovered.name} matches original "
                              f"(SHA-256 {sha256(recovered)[:12]}...)" if same
                              else "Recovered file differs from the original")
            return test

        check(DEC, "Text file is recovered exactly",
              "Recovered file has the same SHA-256 as the original",
              t_roundtrip(text_file, text_pkg, work / "message_decrypted.txt"))
        check(DEC, "Binary file is recovered exactly, extension kept",
              "photo_decrypted.bin matches the original bytes",
              t_roundtrip(bin_file, work / "photo.qsafe",
                          work / "photo_decrypted.bin"))
        check(DEC, "Empty file survives a full round trip",
              "empty_decrypted.dat is recovered (0 bytes)",
              t_roundtrip(empty_file, work / "empty.qsafe",
                          work / "empty_decrypted.dat"))

        # ------------------------------------------------ SIGNATURE
        data = text_pkg.read_bytes()
        parts = fe.parse_package(data)
        regions = {name: (start, end) for name, start, end in parts["regions"]}

        def write_modified(name, region, offset=0):
            modified = bytearray(data)
            modified[regions[region][0] + offset] ^= 1
            path = work / name
            path.write_bytes(bytes(modified))
            return path

        def t_verify_ok():
            status, value = attempt(fe.op_verify, text_pkg)
            return status == "ok", value if status == "ok" else f"{status}: {value}"
        check(SIG, "Authentic package passes verification",
              "Signature valid for Alice's public key", t_verify_ok)

        def t_bad_sig():
            modified = bytearray(data)
            modified[regions["ML-DSA-65 signature"][0]] ^= 1
            ok = fe.signature_is_valid(fe.parse_package(bytes(modified)),
                                       fe.load_key("sign_public"))
            return not ok, "Signature rejected" if not ok else "Signature ACCEPTED"
        check(SIG, "Modified signature is rejected",
              "ML-DSA-65 verification fails", t_bad_sig)

        def t_other_signer():
            other_public, _ = fe.signature.keygen()
            ok = fe.signature_is_valid(parts, other_public)
            return not ok, ("Signature rejected" if not ok
                            else "Signature ACCEPTED for the wrong signer")
        check(SIG, "Signature from a different signer is rejected",
              "A different ML-DSA public key does not verify the package",
              t_other_signer)

        def t_verify_modified():
            path = write_modified("tampered_verify.qsafe",
                                  "AES-GCM ciphertext + tag")
            return rejected_cleanly(attempt(fe.op_verify, path))
        check(SIG, "Verify operation rejects a modified package",
              "Verification fails with a clear message", t_verify_modified)

        def t_decrypt_needs_signature():
            # Only the signature is bad: AES-GCM alone would still accept the
            # data, so only a real signature check can stop this.
            path = write_modified("tampered_sigonly.qsafe", "ML-DSA-65 signature")
            status, value = attempt(fe.op_decrypt, path)
            leaked = list(work.glob("tampered_sigonly_decrypted*"))
            ok = status == "rejected" and not leaked
            return ok, ("Rejected before decryption, no output written" if ok
                        else f"{status}; output files: {[p.name for p in leaked]}")
        check(SIG, "Decrypt verifies the signature before accepting a package",
              "Package with a bad signature (intact ciphertext) is refused",
              t_decrypt_needs_signature)

        # ------------------------------------------------ INTEGRITY
        for region_name, start, _end in parts["regions"]:
            def t_region(start=start):
                modified = bytearray(data)
                modified[start] ^= 1
                report = fe.analyze_package(bytes(modified))
                failed = [label for key, label in CHECK_LABELS
                          if report[key][0] is False]
                return (bool(failed),
                        "Detected by: " + ", ".join(failed) if failed
                        else "NOT DETECTED")
            check(INT, f"One-byte change in {region_name} is detected",
                  "At least one security check fails", t_region)

        def t_gcm_ciphertext():
            modified = bytearray(data)
            modified[regions["AES-GCM ciphertext + tag"][0]] ^= 1
            report = fe.analyze_package(bytes(modified))
            ok = report["authentication"][0] is False
            return ok, ("AES-GCM authentication failed" if ok
                        else "AES-GCM did not notice the change")
        check(INT, "Ciphertext change fails AES-GCM authentication",
              "Authentication tag check fails on its own", t_gcm_ciphertext)

        def t_sig_only():
            modified = bytearray(data)
            modified[regions["ML-DSA-65 signature"][0]] ^= 1
            report = fe.analyze_package(bytes(modified))
            ok = (report["signature"][0] is False
                  and report["authentication"][0] is True)
            return ok, (f"Signature: {report['signature'][0]}, "
                        f"AES-GCM: {report['authentication'][0]}")
        check(INT, "Signature-only change is caught by ML-DSA, not AES-GCM",
              "Signature fails while AES-GCM still passes (different jobs)",
              t_sig_only)

        def t_truncated():
            report = fe.analyze_package(data[:-1])
            failed = [label for key, label in CHECK_LABELS
                      if report[key][0] is False]
            return bool(failed), ("Detected by: " + ", ".join(failed)
                                  if failed else "NOT DETECTED")
        check(INT, "Package with one byte removed is detected",
              "At least one security check fails", t_truncated)

        def t_extended():
            report = fe.analyze_package(data + b"\x00")
            failed = [label for key, label in CHECK_LABELS
                      if report[key][0] is False]
            return bool(failed), ("Detected by: " + ", ".join(failed)
                                  if failed else "NOT DETECTED")
        check(INT, "Package with one byte appended is detected",
              "At least one security check fails", t_extended)

        def t_no_output():
            path = write_modified("tampered_dec.qsafe", "AES-GCM ciphertext + tag")
            status, value = attempt(fe.op_decrypt, path)
            leaked = list(work.glob("tampered_dec_decrypted*"))
            ok = status == "rejected" and not leaked
            return ok, ("Rejected and no output file was written" if ok
                        else f"{status}; output files: {[p.name for p in leaked]}")
        check(INT, "Decrypt refuses a modified package and writes nothing",
              "Error raised, no decrypted file created", t_no_output)

        # ------------------------------------------------ KEY VALIDATION
        def t_regenerated():
            fe.set_key_folder(keys_b)
            quiet(fe.generate_keys)
            verify = attempt(fe.op_verify, text_pkg)
            decrypt = attempt(fe.op_decrypt, text_pkg)
            ok = verify[0] == "rejected" and decrypt[0] == "rejected"
            return ok, ("Verify and Decrypt both rejected the old package"
                        if ok else f"verify: {verify[0]}, decrypt: {decrypt[0]}")
        check(KEY, "Package is rejected under a different key set",
              "New keys cannot verify or decrypt an older package", t_regenerated)

        def t_wrong_kem():
            wrong_private = fe.load_key("kem_private")      # keys_b
            plaintext = fe.authentication_is_valid(parts, wrong_private)
            ok = plaintext is None
            return ok, ("AES-GCM authentication failed" if ok
                        else "Wrong ML-KEM key decrypted the data")
        check(KEY, "Wrong ML-KEM private key cannot decrypt",
              "Different shared secret, so AES-GCM authentication fails",
              t_wrong_kem)

        def t_missing_keys():
            fe.set_key_folder(keys_c)           # folder does not exist
            status, value = attempt(fe.op_encrypt, text_file)
            ok = status == "rejected" and "key" in value.lower()
            return ok, (f"Rejected cleanly: {value}" if ok
                        else f"{status}: {value}")
        check(KEY, "Missing key files are reported clearly",
              "Clear error asking the user to run Key Generation",
              t_missing_keys)

        fe.set_key_folder(keys_a)

        # ------------------------------------------------ ERROR HANDLING
        check(ERR, "Missing input file",
              "Clean 'file not found' error, no crash",
              lambda: rejected_cleanly(attempt(fe.op_encrypt, work / "nope.txt")))

        check(ERR, "Decrypting a file that was never encrypted",
              "Clean 'not found' error, no crash",
              lambda: rejected_cleanly(
                  attempt(fe.op_decrypt, work / "never_encrypted.txt")))

        def t_empty_package():
            path = work / "zero.qsafe"
            path.write_bytes(b"")
            return rejected_cleanly(attempt(fe.op_verify, path))
        check(ERR, "Empty .qsafe file", "Clean 'too short or corrupted' error",
              t_empty_package)

        def t_truncated_package():
            path = work / "half.qsafe"
            path.write_bytes(data[:len(data) // 2])
            return rejected_cleanly(attempt(fe.op_decrypt, path))
        check(ERR, "Truncated .qsafe file", "Clean 'too short or corrupted' error",
              t_truncated_package)

        def t_junk_package():
            path = work / "junk.qsafe"
            path.write_bytes(os.urandom(6000))
            return rejected_cleanly(attempt(fe.op_verify, path))
        check(ERR, "Random junk saved as .qsafe",
              "Clean 'invalid file format' error", t_junk_package)

        check(ERR, "Trying to encrypt a .qsafe package",
              "Refused with a clear message",
              lambda: rejected_cleanly(attempt(fe.op_encrypt, text_pkg)))

    finally:
        fe.set_key_folder(original_key_folder)
        shutil.rmtree(work, ignore_errors=True)

    return results


def main():
    results = run_all()
    passed = sum(1 for r in results if r["passed"])
    print(json.dumps({"results": results, "total": len(results),
                      "passed": passed}))
    return 0


if __name__ == "__main__":
    sys.exit(main())