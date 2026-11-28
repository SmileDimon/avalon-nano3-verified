#!/usr/bin/env python3
"""Мини-клиент Avalon Nano 3 API 4028 (только штатные команды).

Примеры:
    AVALON_IP=192.168.1.100 python3 scripts/miner.py status
    AVALON_IP=192.168.1.100 python3 scripts/miner.py ascset "0,help"
    AVALON_IP=192.168.1.100 python3 scripts/miner.py api summary
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket

DEFAULT_IP = "192.168.1.100"
DEFAULT_PORT = 4028

HOST = (
    os.environ.get("AVALON_IP", DEFAULT_IP),
    int(os.environ.get("AVALON_PORT", DEFAULT_PORT)),
)


def api(command: str, param: str | None = None, timeout: float = 6.0) -> dict:
    """Отправить команду и вернуть распарсенный JSON-ответ."""
    request: dict[str, str] = {"command": command}
    if param is not None:
        request["parameter"] = param
    with socket.create_connection(HOST, timeout=timeout) as sock:
        sock.sendall((json.dumps(request) + "\n").encode())
        chunks: list[bytes] = []
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
            if b"}\x00" in chunk:
                break
    text = b"".join(chunks).decode("utf-8", "replace").strip("\x00\n ")
    if not text:
        raise RuntimeError("пустой ответ от майнера")
    return json.loads(text)


def _field(mm: str, key: str) -> str | None:
    match = re.search(key + r"\[([^\]]*)\]", mm)
    return match.group(1) if match else None


def status() -> dict:
    """Ключевые поля телеметрии из stats (read-only)."""
    stats = api("stats")["STATS"][0]
    mm = stats.get("MM ID0", "")
    return {
        "worklevel": _field(mm, "WORKLEVEL"),
        "ghs_avg": _field(mm, "GHSavg"),
        "ghs_spd": _field(mm, "GHSspd"),
        "tmax": _field(mm, "TMax"),
        "tavg": _field(mm, "TAvg"),
        "tart": _field(mm, "TarT"),
        "fan1": _field(mm, "Fan1"),
        "fanr": _field(mm, "FanR"),
        "pll0": _field(mm, "PLL0"),
        "sf0": _field(mm, "SF0"),
        "ata0": _field(mm, "ATA0"),
        "ata1": _field(mm, "ATA1"),
        "ata2": _field(mm, "ATA2"),
        "mpo": _field(mm, "MPO"),
        "adj": _field(mm, "ADJ"),
        "pvt_v0": _field(mm, "PVT_V0"),
        "pvt_t0": _field(mm, "PVT_T0"),
        "ps": _field(mm, "PS"),
        "vo": _field(mm, "Vo"),
        "freq": _field(mm, "Freq"),
    }


def main(argv: list[str] | None = None) -> int:
    global HOST
    parser = argparse.ArgumentParser(description="Avalon Nano 3 API 4028")
    parser.add_argument("action", choices=["status", "ascset", "api"])
    parser.add_argument("value", nargs="?", help="параметр ascset/команда api")
    parser.add_argument("--ip", default=os.environ.get("AVALON_IP", DEFAULT_IP))
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("AVALON_PORT", DEFAULT_PORT))
    )
    args = parser.parse_args(argv)
    HOST = (args.ip, args.port)

    if args.action == "status":
        print(json.dumps(status(), indent=1, ensure_ascii=False))
        return 0
    if args.action == "ascset":
        if not args.value:
            parser.error('нужен параметр ascset, например "0,help"')
        print(json.dumps(api("ascset", args.value), ensure_ascii=False))
        return 0
    if not args.value:
        parser.error("нужна команда API, например summary")
    print(json.dumps(api(args.value), indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
