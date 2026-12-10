"""Manager local de parole: un seif criptat cu o parolă master.

Cheia de 256 de biți se derivă din parola master cu PBKDF2-HMAC-SHA256
(sare aleatorie de 16 octeți, 600 000 de iterații). Datele se criptează cu
AES-256-GCM, cu un nonce nou de 12 octeți la fiecare salvare; antetul
fișierului (versiune, KDF, iterații, sare) este autentificat ca date
asociate, deci orice modificare a fișierului este detectată.
"""

import argparse
import base64
import getpass
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from main import build_pools, copy_to_clipboard, generate_password, positive_int

FORMAT_VERSION = 1
KDF_NAME = "pbkdf2-sha256"
KDF_ITERATIONS = 600_000
SALT_SIZE = 16
NONCE_SIZE = 12
DEFAULT_VAULT = Path.home() / ".password_vault.json"


class VaultError(Exception):
    pass


def b64e(data):
    return base64.b64encode(data).decode("ascii")


def b64d(text):
    return base64.b64decode(text.encode("ascii"), validate=True)


def derive_key(master, salt, iterations):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(master.encode("utf-8"))


def header_aad(header):
    """Canonical encoding of the header, authenticated together with the data."""
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


class Vault:
    def __init__(self, path, key, header, entries):
        self.path = path
        self._key = key
        self._header = header
        self.entries = entries

    @classmethod
    def create(cls, path, master):
        salt = os.urandom(SALT_SIZE)
        header = {
            "version": FORMAT_VERSION,
            "kdf": KDF_NAME,
            "iterations": KDF_ITERATIONS,
            "salt": b64e(salt),
        }
        return cls(path, derive_key(master, salt, KDF_ITERATIONS), header, {})

    @classmethod
    def open(cls, path, master):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            header = {k: raw[k] for k in ("version", "kdf", "iterations", "salt")}
            nonce = b64d(raw["nonce"])
            ciphertext = b64d(raw["ciphertext"])
            salt = b64d(header["salt"])
        except FileNotFoundError:
            raise VaultError(f"seiful {path} nu există; rulează mai întâi `init`") from None
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise VaultError(f"fișierul seifului este invalid: {exc}") from exc
        if header["version"] != FORMAT_VERSION or header["kdf"] != KDF_NAME:
            raise VaultError("format de seif nesuportat")

        key = derive_key(master, salt, int(header["iterations"]))
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, header_aad(header))
        except InvalidTag:
            raise VaultError("parolă master greșită sau fișier modificat") from None
        return cls(path, key, header, json.loads(plaintext.decode("utf-8")))

    def change_master(self, new_master):
        salt = os.urandom(SALT_SIZE)
        self._header = dict(self._header, iterations=KDF_ITERATIONS, salt=b64e(salt))
        self._key = derive_key(new_master, salt, KDF_ITERATIONS)

    def save(self):
        nonce = os.urandom(NONCE_SIZE)
        plaintext = json.dumps(self.entries, ensure_ascii=False).encode("utf-8")
        ciphertext = AESGCM(self._key).encrypt(nonce, plaintext, header_aad(self._header))
        document = dict(self._header, nonce=b64e(nonce), ciphertext=b64e(ciphertext))

        # Write to a temporary file and swap it in, so a crash never leaves a
        # half-written vault behind.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".vault-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(document, handle, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


def ask_new_master():
    master = getpass.getpass("Parolă master nouă: ")
    if len(master) < 8:
        raise VaultError("parola master trebuie să aibă cel puțin 8 caractere")
    if getpass.getpass("Confirmă parola master: ") != master:
        raise VaultError("parolele nu coincid")
    return master


def open_vault(path):
    return Vault.open(path, getpass.getpass("Parolă master: "))


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def cmd_init(args):
    if args.file.exists() and not args.force:
        raise VaultError(f"{args.file} există deja (folosește --force ca să-l suprascrii)")
    Vault.create(args.file, ask_new_master()).save()
    print(f"Seif creat: {args.file}")


def cmd_add(args):
    vault = open_vault(args.file)
    if args.name in vault.entries and not args.force:
        raise VaultError(f"intrarea „{args.name}” există deja (folosește --force)")

    if args.manual:
        password = getpass.getpass(f"Parola pentru {args.name}: ")
        if not password:
            raise VaultError("parola nu poate fi goală")
    else:
        password = generate_password(build_pools(args), args.length)

    previous = vault.entries.get(args.name, {})
    vault.entries[args.name] = {
        "username": args.username if args.username is not None else previous.get("username", ""),
        "password": password,
        "url": args.url if args.url is not None else previous.get("url", ""),
        "notes": args.notes if args.notes is not None else previous.get("notes", ""),
        "created": previous.get("created", now()),
        "updated": now(),
    }
    vault.save()
    print(f"Parola pentru „{args.name}” a fost salvată.")
    if args.copy:
        copy_to_clipboard(password)
        print("Parola a fost copiată în clipboard.")
    elif not args.manual:
        print(password)


def cmd_get(args):
    vault = open_vault(args.file)
    entry = vault.entries.get(args.name)
    if entry is None:
        raise VaultError(f"nu există intrarea „{args.name}”")
    for field in ("username", "url", "notes"):
        if entry.get(field):
            print(f"{field}: {entry[field]}")
    if args.copy:
        copy_to_clipboard(entry["password"])
        print("Parola a fost copiată în clipboard.")
    else:
        print(f"password: {entry['password']}")


def cmd_list(args):
    vault = open_vault(args.file)
    if not vault.entries:
        print("Seiful este gol.")
        return
    for name in sorted(vault.entries, key=str.casefold):
        username = vault.entries[name].get("username")
        print(f"{name}  ({username})" if username else name)


def cmd_remove(args):
    vault = open_vault(args.file)
    if vault.entries.pop(args.name, None) is None:
        raise VaultError(f"nu există intrarea „{args.name}”")
    vault.save()
    print(f"Intrarea „{args.name}” a fost ștearsă.")


def cmd_change_master(args):
    vault = open_vault(args.file)
    vault.change_master(ask_new_master())
    vault.save()
    print("Parola master a fost schimbată.")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Manager local de parole, criptat cu o parolă master.")
    parser.add_argument(
        "-f", "--file", type=Path,
        default=Path(os.environ.get("PASSWORD_VAULT", DEFAULT_VAULT)),
        help=f"fișierul seifului (implicit: $PASSWORD_VAULT sau {DEFAULT_VAULT})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="creează un seif nou")
    p.add_argument("--force", action="store_true", help="suprascrie un seif existent")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("add", help="generează (sau introdu) și salvează o parolă")
    p.add_argument("name", help="numele intrării, de ex. github")
    p.add_argument("-u", "--username")
    p.add_argument("--url")
    p.add_argument("--notes")
    p.add_argument("-m", "--manual", action="store_true", help="introdu parola manual în loc s-o generezi")
    p.add_argument("--force", action="store_true", help="înlocuiește o intrare existentă")
    p.add_argument("-c", "--copy", action="store_true", help="copiază parola în clipboard în loc s-o afișezi")
    p.add_argument("-l", "--length", type=positive_int, default=40, help="lungimea parolei generate (implicit: 40)")
    p.add_argument("-s", "--symbols", action="store_true", help="include simboluri")
    p.add_argument("--no-uppercase", action="store_true")
    p.add_argument("--no-lowercase", action="store_true")
    p.add_argument("--no-digits", action="store_true")
    p.add_argument("--exclude-ambiguous", action="store_true")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("get", help="afișează o intrare")
    p.add_argument("name")
    p.add_argument("-c", "--copy", action="store_true", help="copiază parola în clipboard în loc s-o afișezi")
    p.set_defaults(func=cmd_get)

    p = sub.add_parser("list", help="listează numele intrărilor")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("remove", help="șterge o intrare")
    p.add_argument("name")
    p.set_defaults(func=cmd_remove)

    p = sub.add_parser("change-master", help="schimbă parola master")
    p.set_defaults(func=cmd_change_master)

    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        args.func(args)
    except (VaultError, ValueError, RuntimeError) as exc:
        print(f"Eroare: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
