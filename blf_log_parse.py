#!/usr/bin/env python3
#############################################################################
#
###########################################################################

"""Parse a CAN BLF log using a DBC file and write a decoded text report."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import can
import cantools


DBC_FILE = "./can_1.dbc"
LOG_FILE = "./logs.blf"
OUT_FILE = "./parsed_logs.txt"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Decode a CAN BLF log with a DBC file")
    parser.add_argument("--dbc", default=DBC_FILE, help="Path to the DBC file")
    parser.add_argument("--log", default=LOG_FILE, help="Path to the BLF log file")
    parser.add_argument("--out", default=OUT_FILE, help="Output text file for decoded logs")
    return parser.parse_args()


def load_dbc(dbc_path: Path) -> cantools.database.Database:
    print(f"Loading DBC file: {dbc_path}")
    if not dbc_path.exists():
        raise FileNotFoundError(f"DBC file not found: {dbc_path}")
    return cantools.database.load_file(str(dbc_path))


def decode_message(database: cantools.database.Database, message: can.Message) -> dict[str, Any]:
    if message.is_error_frame:
        return {
            "frame_id": message.arbitration_id,
            "is_extended": message.is_extended_id,
            "dlc": message.dlc,
            "data": message.data.hex(),
            "decoded": "<error frame>",
        }

    try:
        db_message = database.get_message_by_frame_id(
            message.arbitration_id,
            force_extended_id=message.is_extended_id,
        )
    except KeyError:
        return {
            "frame_id": message.arbitration_id,
            "is_extended": message.is_extended_id,
            "dlc": message.dlc,
            "data": message.data.hex(),
            "decoded": "<no matching message in DBC>",
        }

    try:
        decoded = db_message.decode(
            message.data,
            scaling=True,
            decode_choices=True,
        )
    except (ValueError, KeyError) as exc:
        decoded = {"decode_error": str(exc)}

    return {
        "frame_id": message.arbitration_id,
        "is_extended": message.is_extended_id,
        "dlc": message.dlc,
        "data": message.data.hex(),
        "name": db_message.name,
        "decoded": decoded,
    }


def format_message(timestamp: float, message: can.Message, decoded: dict[str, Any]) -> str:
    frame_type = "extended" if message.is_extended_id else "standard"
    header = (
        f"{timestamp:0.6f}s | {frame_type} ID=0x{message.arbitration_id:X} | "
        f"DLC={message.dlc} | data={message.data.hex()}"
    )

    if decoded.get("decoded") == "<no matching message in DBC>" or decoded.get("decoded") == "<error frame>":
        return f"{header} | {decoded['decoded']}"

    if "decode_error" in decoded:
        return f"{header} | decode_error={decoded['decode_error']}"

    payload = []
    for key, value in decoded["decoded"].items():
        payload.append(f"{key}={value}")

    if payload:
        return f"{header} | {decoded['name']} | " + " | ".join(payload)
    return header


def parse_log(log_path: Path, database: cantools.database.Database) -> list[str]:
    print(f"Parsing log file: {log_path}")
    if not log_path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    lines: list[str] = []
    with can.BLFReader(str(log_path)) as reader:
        for message in reader:
            decoded = decode_message(database, message)
            lines.append(format_message(message.timestamp, message, decoded))

    return lines


def write_output(out_path: Path, lines: list[str]) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def main() -> None:
    args = parse_args()
    dbc_path = Path(args.dbc).expanduser().resolve()
    log_path = Path(args.log).expanduser().resolve()
    out_path = Path(args.out).expanduser().resolve()

    try:
        database = load_dbc(dbc_path)
        lines = parse_log(log_path, database)
        write_output(out_path, lines)
        print(f"Decoded {len(lines)} CAN frames from {log_path} into {out_path}")
    except FileNotFoundError as exc:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(str(exc) + "\n", encoding="utf-8")
        print(str(exc))


if __name__ == "__main__":
    main()


