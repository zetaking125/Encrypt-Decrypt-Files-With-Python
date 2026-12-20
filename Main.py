import hashlib
import os
import sys
import base64
import argparse
from getpass import getpass
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding


def hash_file(filepath: str, algorithm: str = "sha256") -> str:
    """Compute hash of a file using the specified algorithm."""
    if algorithm not in hashlib.algorithms_available:
        raise ValueError(f"Unsupported hash: {algorithm}")
    hash_func = hashlib.new(algorithm)
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(8192)
            if not chunk:
                break
            hash_func.update(chunk)
    return hash_func.hexdigest()


def derive_key_from_password(password: str, length: int = 32) -> bytes:
    """
    Derives a key from password SHA-256.
    This is a simple approach, for production use PBKDF2 or scrypt.
    """
    pw_bytes = password.encode("utf-8")
    return hashlib.sha256(pw_bytes).digest()[:length]


def encrypt_file(input_path: str, output_path: str, password: str) -> None:
    """Encrypt a file AES-256-CBC with PKCS7. Output is base64-encoded text."""
    backend = default_backend()
    key = derive_key_from_password(password, 32)  # AES-256 key size
    iv = os.urandom(16)  # AES block size is 16
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=backend)
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(128).padder()  # size 128 bits = 16 bytes
    with open(input_path, "rb") as fin:
        parts = [iv]
        while True:
            chunk = fin.read(8192)
            if not chunk:
                padded_data = padder.update(chunk) + padder.finalize()
                encrypted = encryptor.update(padded_data) + encryptor.finalize()
                parts.append(encrypted)
                break
            padded_data = padder.update(chunk)
            encrypted = encryptor.update(padded_data)
            parts.append(encrypted)
    blob = b"".join(parts)
    encoded = base64.b64encode(blob).decode("ascii")
    with open(output_path, "w", encoding="utf-8") as fout:
        fout.write(encoded)


def base64_encode_file(input_path: str, output_path: str) -> None:
    """Base64-encode a file to text output."""
    with open(input_path, "rb") as fin:
        encoded = base64.b64encode(fin.read()).decode("ascii")
    with open(output_path, "w", encoding="utf-8") as fout:
        fout.write(encoded)


def base64_decode_file(input_path: str, output_path: str) -> None:
    """Base64-decode a text file to binary output."""
    with open(input_path, "r", encoding="utf-8") as fin:
        decoded = base64.b64decode(fin.read())
    with open(output_path, "wb") as fout:
        fout.write(decoded)


def decrypt_file(input_path: str, output_path: str, password: str) -> None:
    """Decrypt a base64-encoded encrypted file by file path."""
    backend = default_backend()
    key = derive_key_from_password(password, 32)
    with open(input_path, "r", encoding="utf-8") as fin:
        blob = base64.b64decode(fin.read())
    iv = blob[:16]
    ciphertext = blob[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=backend)
    decryptor = cipher.decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    decrypted_data = decryptor.update(ciphertext) + decryptor.finalize()
    unpadded = unpadder.update(decrypted_data) + unpadder.finalize()
    with open(output_path, "wb") as fout:
        fout.write(unpadded)


def menu():
    while True:
        print("\n=== File Hashing and Encryption Tool ===")
        print("1. Hash a file")
        print("2. Encrypt a file")
        print("3. Decrypt a file")
        print("4. Base64 encode a file")
        print("5. Base64 decode a file")
        print("6. Exit")
        choice = input("Choose an option (1-6): ").strip()
        try:
            if choice == "1":
                filepath = input("Path to the input file: ").strip()
                algorithm = input("Hash algorithm (default sha256): ").strip() or "sha256"
                h = hash_file(filepath, algorithm.lower())
                print(f"{algorithm.upper()} hash of '{filepath}':\n{h}")
            elif choice == "2":
                input_path = input("Path to the file to encrypt: ").strip()
                output_path = input("Path to save the encrypted file: ").strip()
                password = getpass("Enter password: ")
                confirm = getpass("Confirm password: ")
                if password != confirm:
                    print("Passwords do not match. Aborting.")
                    continue
                encrypt_file(input_path, output_path, password)
                print(f"File encrypted and saved to '{output_path}'")
            elif choice == "3":
                input_path = input("Path to the encrypted file: ").strip()
                output_path = input("Path to save the decrypted file: ").strip()
                password = getpass("Enter decryption password: ")
                decrypt_file(input_path, output_path, password)
                print(f"File decrypted and saved to '{output_path}'")
            elif choice == "4":
                input_path = input("Path to the file to encode: ").strip()
                output_path = input("Path to save the base64 output: ").strip()
                base64_encode_file(input_path, output_path)
                print(f"File base64-encoded and saved to '{output_path}'")
            elif choice == "5":
                input_path = input("Path to the base64 file: ").strip()
                output_path = input("Path to save the decoded output: ").strip()
                base64_decode_file(input_path, output_path)
                print(f"File base64-decoded and saved to '{output_path}'")
            elif choice == "6":
                print("Goodbye.")
                break
            else:
                print("Invalid option. Choose 1-4.")
        except Exception as e:
            print(f"Error: {e}")


def main():
    parser = argparse.ArgumentParser(description="File Hashing and Encryption Tool")
    subparsers = parser.add_subparsers(dest="command", help="Choose an operation")
    # Hash command
    parser_hash = subparsers.add_parser("hash", help="Calculate hash of a file")
    parser_hash.add_argument("filepath", help="Path to the input file")
    parser_hash.add_argument("-a", "--algorithm", default="sha256", help="Hash algorithm (default: sha256)")
    # Encrypt command
    parser_encrypt = subparsers.add_parser("encrypt", help="Encrypt a file")
    parser_encrypt.add_argument("input", help="Path to the file to encrypt")
    parser_encrypt.add_argument("output", help="Path to save the encrypted file")
    # Decrypt command
    parser_decrypt = subparsers.add_parser("decrypt", help="Decrypt a file")
    parser_decrypt.add_argument("input", help="Path to the encrypted file")
    parser_decrypt.add_argument("output", help="Path to save the decrypted file")
    # Base64 encode command
    parser_b64enc = subparsers.add_parser("b64encode", help="Base64-encode a file")
    parser_b64enc.add_argument("input", help="Path to the input file")
    parser_b64enc.add_argument("output", help="Path to save the base64 output")
    # Base64 decode command
    parser_b64dec = subparsers.add_parser("b64decode", help="Base64-decode a file")
    parser_b64dec.add_argument("input", help="Path to the base64 file")
    parser_b64dec.add_argument("output", help="Path to save the decoded output")
    args = parser.parse_args()
    try:
        if args.command == "hash":
            h = hash_file(args.filepath, args.algorithm.lower())
            print(f"{args.algorithm.upper()} hash of '{args.filepath}':\n{h}")
        elif args.command == "encrypt":
            password = getpass("Enter password: ")
            confirm = getpass("Confirm password: ")
            if password != confirm:
                print("Passwords do not match. Aborting.", file=sys.stderr)
                sys.exit(1)
            encrypt_file(args.input, args.output, password)
            print(f"File encrypted and saved to '{args.output}'")
        elif args.command == "decrypt":
            password = getpass("Enter decryption password: ")
            decrypt_file(args.input, args.output, password)
            print(f"File decrypted and saved to '{args.output}'")
        elif args.command == "b64encode":
            base64_encode_file(args.input, args.output)
            print(f"File base64-encoded and saved to '{args.output}'")
        elif args.command == "b64decode":
            base64_decode_file(args.input, args.output)
            print(f"File base64-decoded and saved to '{args.output}'")
        else:
            menu()
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
