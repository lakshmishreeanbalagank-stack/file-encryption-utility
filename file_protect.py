#!/usr/bin/env python3
"""File Protection Utility: AES-256-GCM file encryption with PBKDF2 key derivation.

Usage:
    python file_protect.py encrypt <file> [-o OUTPUT]
    python file_protect.py decrypt <file.enc> [-o OUTPUT]

File format: MAGIC(4) | SALT(16) | NONCE(12) | CIPHERTEXT | TAG(16)
"""
import argparse
import getpass
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"FPU1"          # format identifier and version
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32             # 32 bytes = AES-256
ITERATIONS = 600_000     # slows down password guessing
HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from a password using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN,
                     salt=salt, iterations=ITERATIONS)
    return kdf.derive(password.encode("utf-8"))


def encrypt(data: bytes, password: str) -> bytes:
    salt = os.urandom(SALT_LEN)      # new for every file
    nonce = os.urandom(NONCE_LEN)    # new for every encryption
    header = MAGIC + salt + nonce
    # The header is authenticated too, so it cannot be altered unnoticed.
    return header + AESGCM(derive_key(password, salt)).encrypt(nonce, data, header)


def decrypt(blob: bytes, password: str) -> bytes:
    if len(blob) < HEADER_LEN + TAG_LEN or not blob.startswith(MAGIC):
        raise ValueError("not a valid encrypted file")
    header = blob[:HEADER_LEN]
    salt = header[len(MAGIC):len(MAGIC) + SALT_LEN]
    nonce = header[-NONCE_LEN:]
    # Raises InvalidTag if the MAC check fails; no plaintext is returned.
    return AESGCM(derive_key(password, salt)).decrypt(nonce, blob[HEADER_LEN:], header)


def main() -> int:
    parser = argparse.ArgumentParser(description="AES-256 file protection utility")
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("file")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()

    if args.output:
        output = args.output
    elif args.mode == "encrypt":
        output = args.file + ".enc"
    elif args.file.endswith(".enc"):
        output = args.file[:-4]
    else:
        output = args.file + ".dec"

    if os.path.exists(output):
        print(f"Error: '{output}' already exists; not overwriting.", file=sys.stderr)
        return 1

    try:
        with open(args.file, "rb") as f:
            data = f.read()

        password = getpass.getpass("Password: ")
        if args.mode == "encrypt":
            if len(password) < 8:
                print("Error: password must be at least 8 characters.", file=sys.stderr)
                return 1
            if password != getpass.getpass("Confirm password: "):
                print("Error: passwords do not match.", file=sys.stderr)
                return 1
            result = encrypt(data, password)
        else:
            result = decrypt(data, password)

        with open(output, "xb") as f:
            f.write(result)
    except InvalidTag:
        print("Error: integrity check FAILED (wrong password or file was modified).",
              file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"{args.mode.title()}ion successful: {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
