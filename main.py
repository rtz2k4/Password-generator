import argparse
import secrets
import shutil
import subprocess
import sys


UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
DIGITS = "0123456789"
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
AMBIGUOUS = "0O1Il"


def positive_int(value):
    """Parse an integer that must be greater than zero."""
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("trebuie să fie un număr întreg") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("trebuie să fie mai mare decât 0")
    return number


def copy_to_clipboard(text):
    """Copy text using a clipboard utility available on the current system."""
    if sys.platform == "win32":
        command = ["clip"]
    elif sys.platform == "darwin":
        command = ["pbcopy"]
    else:
        command = next(
            ([tool] for tool in ("wl-copy", "xclip", "xsel") if shutil.which(tool)),
            None,
        )
        if command is None:
            raise RuntimeError(
                "nu am găsit un utilitar pentru clipboard; instalează wl-clipboard, "
                "xclip sau xsel și încearcă din nou"
            )
        if command[0] == "xclip":
            command += ["-selection", "clipboard"]
        elif command[0] == "xsel":
            command += ["--clipboard", "--input"]

    try:
        subprocess.run(command, input=text, text=True, check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(f"copierea în clipboard a eșuat: {exc}") from exc


def parse_args():
    parser = argparse.ArgumentParser(
        description="Generează parole aleatorii, criptografic sigure."
    )
    parser.add_argument(
        "-l", "--length", type=positive_int, default=40,
        help="lungimea fiecărei parole (implicit: 40)",
    )
    parser.add_argument(
        "-n", "--amount", type=positive_int, default=10,
        help="numărul de parole (implicit: 10)",
    )
    parser.add_argument(
        "--no-uppercase", action="store_true", help="exclude majusculele"
    )
    parser.add_argument(
        "--no-lowercase", action="store_true", help="exclude minusculele"
    )
    parser.add_argument(
        "--no-digits", action="store_true", help="exclude cifrele"
    )
    parser.add_argument(
        "-s", "--symbols", action="store_true", help="include simboluri"
    )
    parser.add_argument(
        "--exclude-ambiguous", action="store_true",
        help="exclude caracterele ambigue 0, O, 1, I și l",
    )
    parser.add_argument(
        "-c", "--copy", action="store_true",
        help="copiază toate parolele în clipboard",
    )
    args = parser.parse_args()
    try:
        args.pools = build_pools(args)
    except ValueError as exc:
        parser.error(str(exc))
    return args


def build_pools(args):
    """Build the character pools from parsed options; raise ValueError if invalid."""
    pools = []
    if not args.no_uppercase:
        pools.append(UPPERCASE)
    if not args.no_lowercase:
        pools.append(LOWERCASE)
    if not args.no_digits:
        pools.append(DIGITS)
    if args.symbols:
        pools.append(SYMBOLS)

    if args.exclude_ambiguous:
        pools = ["".join(char for char in pool if char not in AMBIGUOUS) for pool in pools]
    pools = [pool for pool in pools if pool]
    if not pools:
        raise ValueError("selectează cel puțin o categorie de caractere")
    if args.length < len(pools):
        raise ValueError(
            f"lungimea trebuie să fie cel puțin {len(pools)} pentru a include "
            "fiecare categorie selectată"
        )
    return pools


def generate_password(pools, length):
    # Include at least one character from every selected category.
    chars = [secrets.choice(pool) for pool in pools]
    alphabet = "".join(pools)
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def main():
    args = parse_args()
    passwords = [generate_password(args.pools, args.length) for _ in range(args.amount)]
    output = "\n".join(passwords)
    print(output)

    if args.copy:
        try:
            copy_to_clipboard(output)
        except RuntimeError as exc:
            print(f"Eroare: {exc}", file=sys.stderr)
            return 1
        print("Parolele au fost copiate în clipboard.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
