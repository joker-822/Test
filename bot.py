import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
import hashlib
import html
import io
import json
import logging
import os
import random
import socket
import time
from urllib.parse import unquote
from zoneinfo import ZoneInfo
import requests
from telegram import Bot, InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    ApplicationBuilder,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)

BOT_TOKEN = os.environ.get(
    "BOT_TOKEN",
    "9171280315:AAGTviF5wg7ubf-twqt1C61p9YG7M6pslzw",
)
CHANNEL_ID = os.environ.get("CHANNEL_ID", "@virtualvpnkey")
ADMIN_USER_ID = int(os.environ.get("ADMIN_USER_ID", "8753276677"))
SUB_URL = "https://shadowmere.xyz/api/b64sub/"
STATE_FILE = os.environ.get("STATE_FILE", "bot_state.json")
TZ = ZoneInfo("Asia/Yangon")

MORNING_KEYWORDS = ("singapore", "sg", "🇸🇬")
AFTERNOON_KEYWORDS = ("japan", "jp", "🇯🇵")
BACKUP_KEYWORDS = (
    "us", "united states", "🇺🇸",
    "taiwan", "tw", "🇹🇼",
    "hong kong", "hk", "🇭🇰",
    "netherlands", "nl", "🇳🇱",
    "germany", "de", "🇩🇪",
)
AEAD_CIPHERS = ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305")

DEFAULT_STATE = {
    "interval_seconds": int(os.environ.get("INTERVAL_SECONDS", "21600")),
    "schedule_mode": "interval",  # "interval" or "daily_8_13"
    "max_ping_ms": 500,
    "multi_ping": True,
    "prefer_aead": True,
    "dedup_enabled": True,
    "ping_enabled": True,
    "replace_old_post": False,
    "cooldown_seconds": 60,
    "posted_hashes": [],
    "last_channel_msg_id": None,
    "last_post_ts": 0.0,
    "last_post_mmt": "—",
    "last_ping_ms": None,
    "total_posts": 0,
}


def load_state() -> dict:
    data = json.loads(json.dumps(DEFAULT_STATE))
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                data.update(saved)
        except Exception as e:
            logging.warning("Failed to load state file: %s", e)
    data["posted_hashes"] = list(dict.fromkeys(data.get("posted_hashes", [])))[-500:]
    return data


def save_state(state: dict) -> None:
    try:
        payload = dict(state)
        payload["posted_hashes"] = list(dict.fromkeys(payload.get("posted_hashes", [])))[-500:]
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
    except Exception as e:
        logging.warning("Failed to save state file: %s", e)


STATE = load_state()
NEXT_RUN_TS = time.time() + STATE["interval_seconds"]


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def parse_ss_host_port(ss_url: str) -> tuple[str | None, int | None]:
    try:
        without_scheme = ss_url[5:].split("#", 1)[0].strip()
        if "@" in without_scheme:
            host_port = without_scheme.rsplit("@", 1)[1]
        else:
            padded = without_scheme + "=" * ((4 - len(without_scheme) % 4) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8", errors="ignore")
            if "@" not in decoded:
                return None, None
            host_port = decoded.rsplit("@", 1)[1]

        host_port = host_port.split("/", 1)[0].split("?", 1)[0].strip()
        if host_port.startswith("["):
            host, rest = host_port[1:].split("]", 1)
            port = int(rest.lstrip(":"))
            return host, port

        if ":" not in host_port:
            return None, None
        host, port_str = host_port.rsplit(":", 1)
        return host.strip(), int(port_str.strip())
    except Exception:
        return None, None


def tcp_ping_once(host: str, port: int, timeout: float = 1.3) -> float | None:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return round((time.perf_counter() - start) * 1000.0, 1)
    except Exception:
        return None


def probe_key_latency(host: str, port: int, multi: bool) -> float | None:
    first = tcp_ping_once(host, port, timeout=1.3)
    if first is None:
        return None
    if not multi:
        return first
    second = tcp_ping_once(host, port, timeout=1.3)
    if second is None:
        return first
    return round((first + second) / 2.0, 1)


def ping_keys_map(keys: list[str], max_workers: int = 16) -> dict[str, float | None]:
    results: dict[str, float | None] = {}
    targets: list[tuple[str, str, int]] = []
    multi = bool(STATE.get("multi_ping", True))

    for k in keys:
        host, port = parse_ss_host_port(k)
        if host and port and 1 <= port <= 65535:
            targets.append((k, host, port))
        else:
            results[k] = None

    if not targets:
        return results

    workers = max(1, min(max_workers, len(targets)))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_map = {
            executor.submit(probe_key_latency, host, port, multi): k
            for k, host, port in targets
        }
        for future in as_completed(future_map):
            k = future_map[future]
            try:
                results[k] = future.result()
            except Exception:
                results[k] = None

    return results
