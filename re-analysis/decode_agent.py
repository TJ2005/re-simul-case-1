#!/usr/bin/env python3
import argparse
import base64
import re
import string
from pathlib import Path
from typing import Iterable, List, Tuple

BASE64_PATTERN = re.compile(r'"([A-Za-z0-9+/]{12,}={0,2})"')
XOR_KEY_PATTERN = re.compile(r"XOR_KEY\s*=\s*(\d+)")
XOR_VALUES_PATTERN = re.compile(r"ENCODED_TEAM_TAG\s*=\s*\[([^\]]+)\]")


def is_mostly_printable(text: str) -> bool:
    printable = sum(1 for char in text if char in string.printable)
    return bool(text) and (printable / len(text) >= 0.9)


def decode_base64_candidates(source: str) -> List[Tuple[str, str]]:
    decoded: List[Tuple[str, str]] = []
    seen = set()

    for match in BASE64_PATTERN.finditer(source):
        token = match.group(1)
        if token in seen:
            continue
        seen.add(token)

        try:
            raw = base64.b64decode(token, validate=True)
            text = raw.decode("utf-8")
        except Exception:
            continue

        if is_mostly_printable(text):
            decoded.append((token, text))

    return decoded


def decode_xor_tag(source: str) -> str:
    key_match = XOR_KEY_PATTERN.search(source)
    values_match = XOR_VALUES_PATTERN.search(source)

    if not key_match or not values_match:
        return "XOR tag not found"

    key = int(key_match.group(1))
    values = [int(item.strip()) for item in values_match.group(1).split(",") if item.strip()]
    return "".join(chr(value ^ key) for value in values)


def print_section(title: str) -> None:
    print("=" * len(title))
    print(title)
    print("=" * len(title))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Decode classroom agent obfuscation")
    parser.add_argument(
        "--agent-path",
        default="../red-team/agent.py",
        help="Path to agent.py relative to the current working directory",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    agent_path = Path(args.agent_path).resolve()

    if not agent_path.exists():
        raise SystemExit(f"Agent file not found: {agent_path}")

    source = agent_path.read_text(encoding="utf-8", errors="replace")

    print_section("Decoded Base64 Tokens")
    decoded_tokens = decode_base64_candidates(source)
    if not decoded_tokens:
        print("No printable base64 tokens found.")
    else:
        for token, decoded in decoded_tokens:
            print(f"token:   {token}")
            print(f"decoded: {decoded}")
            print("-")

    print_section("Decoded XOR Team Tag")
    print(decode_xor_tag(source))


if __name__ == "__main__":
    main()
