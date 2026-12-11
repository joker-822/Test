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
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

BOT_TOKEN = os.environ.get(
    "BOT_TOKEN",
    "9171280315:AAGTviF5wg7ubf-twqt1C61p9YG7M6pslzw",
).strip()
CHANNEL_ID = os.environ.get("CHANNEL_ID", "@virtualvpnkey").strip()
ADMIN_USER_ID = int(os.environ.get("ADMIN_USER_ID", "8753276677"))

PRIMARY_SUB_URL = os.environ.get("SUB_URL", "https://shadowmere.xyz/api/b64sub/").strip()
EXTRA_SUB_URLS = [
    u.strip()
    for u in os.environ.get("EXTRA_SUB_URLS", "").split(",")
    if u.strip()
]
SUB_URLS = list(dict.fromkeys([PRIMARY_SUB_URL] + EXTRA_SUB_URLS))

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
AEAD_CIPHERS = (
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
)

DEFAULT_STATE = {
    "interval_seconds": int(os.environ.get("INTERVAL_SECONDS", "21600")),
    "schedule_mode": "interval",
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
NEXT_RUN_TS = time.time() + int(STATE.get("interval_seconds", 21600))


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


def ping_keys_map(keys: list[str], max_workers: int = 20) -> dict[str, float | None]:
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

    with ThreadPoolExecutor(max_workers=min(max_workers, len(targets))) as pool:
        future_to_key = {
            pool.submit(probe_key_latency, host, port, multi): k
            for k, host, port in targets
        }
        for fut in as_completed(future_to_key):
            k = future_to_key[fut]
            try:
                results[k] = fut.result()
            except Exception:
                results[k] = None

    return results


def decode_ss_full_text(ss_url: str) -> str:
    parts = [ss_url.lower()]
    if "#" in ss_url:
        parts.append(unquote(ss_url.split("#", 1)[1]).lower())

    body = ss_url[5:].split("#", 1)[0]
    padded = body + "=" * ((4 - len(body) % 4) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            decoded = decoder(padded.encode("utf-8")).decode("utf-8", errors="ignore").lower()
            if decoded:
                parts.append(decoded)
                break
        except Exception:
            continue

    return " ".join(parts)


def is_aead_cipher(key: str) -> bool:
    haystack = decode_ss_full_text(key)
    return any(c in haystack for c in AEAD_CIPHERS)


def match_keywords(key: str, keywords: tuple[str, ...]) -> bool:
    haystack = decode_ss_full_text(key)
    short_codes = {"sg", "jp", "us", "tw", "hk", "nl", "de"}

    for kw in keywords:
        if kw in short_codes:
            cleaned = (
                haystack.replace("-", " ")
                .replace("_", " ")
                .replace("|", " ")
                .replace("/", " ")
                .replace("#", " ")
            )
            tokens = cleaned.split()
            if kw in tokens or f"[{kw}]" in haystack or f"({kw})" in haystack:
                return True
        else:
            if kw in haystack:
                return True
    return False


def detect_region_tag(key: str) -> str:
    if match_keywords(key, MORNING_KEYWORDS):
        return "Singapore"
    if match_keywords(key, AFTERNOON_KEYWORDS):
        return "Japan"
    if match_keywords(key, ("us", "united states", "🇺🇸")):
        return "US"
    if match_keywords(key, ("taiwan", "tw", "🇹🇼")):
        return "Taiwan"
    if match_keywords(key, ("hong kong", "hk", "🇭🇰")):
        return "Hong Kong"
    return "Fast Route"


def get_period_code(now_mmt: datetime) -> tuple[str, str]:
    hour = now_mmt.hour
    if 0 <= hour < 12:
        return "morning", "မနက်ပိုင်း • Singapore ဦးစားပေး"
    if 12 <= hour < 18:
        return "afternoon", "နေ့လည်ပိုင်း • Japan ဦးစားပေး"
    return "evening", "ညပိုင်း • Ping အကောင်းဆုံး"


def _extract_ss_from_payload(raw_text: str) -> list[str]:
    text = raw_text.strip()
    if not text:
        return []

    candidate_texts = [text]
    compact = "".join(text.split())
    padded = compact + "=" * ((4 - len(compact) % 4) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            decoded = decoder(padded.encode("utf-8")).decode("utf-8", errors="ignore")
            if decoded:
                candidate_texts.append(decoded)
        except Exception:
            continue

    keys: list[str] = []
    seen: set[str] = set()
    for blob in candidate_texts:
        for line in blob.splitlines():
            item = line.strip()
            if item.startswith("ss://") and item not in seen:
                seen.add(item)
                keys.append(item)
    return keys


def fetch_ss_keys(urls: list[str] | str = SUB_URLS) -> list[str]:
    url_list = [urls] if isinstance(urls, str) else list(urls)
    header_profiles = [
        {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
            "Accept": "text/plain,text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Cache-Control": "no-cache",
        },
        {
            "User-Agent": (
                "Mozilla/5.0 (Linux; Android 14; SM-S918B) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Mobile Safari/537.36"
            ),
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9,my;q=0.8",
        },
    ]

    errors: list[str] = []
    session = requests.Session()
    session.trust_env = False

    try:
        for u in url_list:
            for hdrs in header_profiles:
                try:
                    resp = session.get(u, headers=hdrs, timeout=25)
                    resp.raise_for_status()
                    keys = _extract_ss_from_payload(resp.text)
                    if keys:
                        return keys
                    errors.append(f"{u}: ss:// key မတွေ့ပါ")
                    break
                except requests.HTTPError as e:
                    status = e.response.status_code if e.response is not None else "?"
                    errors.append(f"{u}: HTTP {status}")
                    if status == 403:
                        continue
                    break
                except Exception as e:
                    errors.append(f"{u}: {e}")
                    break
    finally:
        session.close()

    summary = " | ".join(errors[-3:]) if errors else "Subscription ဆွဲယူ၍ မရပါ"
    raise RuntimeError(f"Subscription fetch failed ({summary})")


def filter_unseen(keys: list[str]) -> list[str]:
    if not STATE.get("dedup_enabled", True):
        return keys
    posted = set(STATE.get("posted_hashes", []))
    unseen = [k for k in keys if key_hash(k) not in posted]
    if not unseen and keys:
        STATE["posted_hashes"] = []
        save_state(STATE)
        return keys
    return unseen


def rank_candidates(candidates: list[str], ping_map: dict[str, float | None]) -> list[tuple[str, float | None]]:
    if not candidates:
        return []

    filtered = list(candidates)
    if STATE.get("ping_enabled", True):
        max_ms = STATE.get("max_ping_ms")
        live = [k for k in filtered if ping_map.get(k) is not None]
        if max_ms is not None:
            within = [k for k in live if (ping_map.get(k) or 999999) <= float(max_ms)]
            if within:
                filtered = within
            elif live:
                filtered = live
        elif live:
            filtered = live

    if STATE.get("prefer_aead", True):
        aead = [k for k in filtered if is_aead_cipher(k)]
        if aead:
            filtered = aead

    if STATE.get("ping_enabled", True):
        filtered.sort(key=lambda k: ping_map.get(k) if ping_map.get(k) is not None else 999999.0)

    return [(k, ping_map.get(k)) for k in filtered]


def pick_two_keys_by_mode(keys: list[str], mode: str, now_mmt: datetime) -> list[tuple[str, str, float | None]]:
    pool = filter_unseen(keys)
    if not pool:
        return []

    ping_map = ping_keys_map(pool) if STATE.get("ping_enabled", True) else {k: None for k in pool}

    effective_mode = mode
    if mode == "auto":
        period, _ = get_period_code(now_mmt)
        effective_mode = "sg" if period == "morning" else ("jp" if period == "afternoon" else "best")

    ordered_pools: list[list[str]] = []
    if effective_mode == "sg":
        sg = [k for k in pool if match_keywords(k, MORNING_KEYWORDS)]
        backup = [k for k in pool if match_keywords(k, BACKUP_KEYWORDS) and k not in sg]
        rest = [k for k in pool if k not in sg and k not in backup]
        ordered_pools = [sg, backup, rest]
    elif effective_mode == "jp":
        jp = [k for k in pool if match_keywords(k, AFTERNOON_KEYWORDS)]
        backup = [k for k in pool if match_keywords(k, BACKUP_KEYWORDS) and k not in jp]
        rest = [k for k in pool if k not in jp and k not in backup]
        ordered_pools = [jp, backup, rest]
    elif effective_mode == "best":
        ordered_pools = [pool]
    else:
        shuffled = list(pool)
        random.shuffle(shuffled)
        ordered_pools = [shuffled]

    picked: list[tuple[str, str, float | None]] = []
    used_set: set[str] = set()

    for grp in ordered_pools:
        ranked = rank_candidates([k for k in grp if k not in used_set], ping_map)
        for k, ms in ranked:
            picked.append((k, detect_region_tag(k), ms))
            used_set.add(k)
            if len(picked) == 2:
                return picked

    return picked


def format_engaging_channel_post(
    items: list[tuple[str, str, float | None]],
    mode: str,
    now_mmt: datetime,
) -> str:
    time_str = html.escape(now_mmt.strftime("%I:%M %p"))
    period_note = (
        "မနက်ပိုင်း route အတွက် ရွေးထားသော 2-Key Pair"
        if mode == "sg" or (mode == "auto" and now_mmt.hour < 12)
        else (
            "နေ့လည်ပိုင်း route အတွက် ရွေးထားသော 2-Key Pair"
            if mode == "jp" or (mode == "auto" and 12 <= now_mmt.hour < 18)
            else "Latency စစ်ပြီး ရွေးချယ်ထားသော 2-Key Pair"
        )
    )

    lines: list[str] = [
        f"⚡ <b>2x Fast SS Keys • {time_str}</b>",
        f"<i>{html.escape(period_note)}</i>",
        "",
    ]

    for idx, (k, tag, ms) in enumerate(items, start=1):
        ping_txt = f" ({ms:.0f}ms)" if ms is not None else ""
        lines.append(f"<b>Key #{idx} — {html.escape(tag)}{html.escape(ping_txt)}</b>")
        lines.append(f"<code>{html.escape(k)}</code>")
        if idx < len(items):
            lines.append("")

    lines.append("")
    lines.append(
        "💡 <b>ဘာကြောင့် လိုင်းပိုကောင်းစေနိုင်လဲ?</b>\n"
        "• Connection response မြန်ပြီး packet drop နည်းစေမယ့် route ကို ဦးစားပေး ရွေးထားပါတယ်\n"
        "• 2 ခုတွဲ ဖြစ်တဲ့အတွက် တစ်ခု နှေးသွားရင် ကျန်တစ်ခုကို ချက်ချင်းပြောင်းသုံးပြီး ဆက်သွားနိုင်ပါတယ်\n"
        "• Video/Stream၊ Social နဲ့ Game စတဲ့ အသုံးပြုမှုအလိုက် ကိုက်ညီရာ key ကို ရွေးစမ်းနိုင်ပါတယ်"
    )
    return "\n".join(lines)


def compute_next_daily_8_13_ts(now_mmt: datetime) -> float:
    slots = [
        now_mmt.replace(hour=8, minute=0, second=0, microsecond=0),
        now_mmt.replace(hour=13, minute=0, second=0, microsecond=0),
    ]
    for s in slots:
        if s > now_mmt:
            return s.timestamp()
    tomorrow_8 = (now_mmt + timedelta(days=1)).replace(hour=8, minute=0, second=0, microsecond=0)
    return tomorrow_8.timestamp()


def sync_schedule_jobs(context: ContextTypes.DEFAULT_TYPE) -> None:
    global NEXT_RUN_TS
    if not context.job_queue:
        return
    for job in context.job_queue.get_jobs_by_name("auto_ss_job"):
        job.schedule_removal()

    now_mmt = datetime.now(TZ)
    if STATE.get("schedule_mode") == "daily_8_13":
        next_ts = compute_next_daily_8_13_ts(now_mmt)
        NEXT_RUN_TS = next_ts
        delay = max(5.0, next_ts - time.time())
        context.job_queue.run_once(scheduled_job, when=delay, name="auto_ss_job")
    else:
        interval = int(STATE.get("interval_seconds", 21600))
        NEXT_RUN_TS = time.time() + interval
        context.job_queue.run_repeating(
            scheduled_job,
            interval=interval,
            first=interval,
            name="auto_ss_job",
        )


def build_panel_keyboard() -> InlineKeyboardMarkup:
    hours = int(STATE.get("interval_seconds", 21600)) // 3600
    sched_btn = "🕒 နေ့စဉ် 8AM/1PM" if STATE.get("schedule_mode") == "daily_8_13" else f"⏱ {hours} နာရီခြား"
    ping_btn = "🏓 Ping: ဖွင့်" if STATE.get("ping_enabled", True) else "🏓 Ping: ပိတ်"
    dedup_btn = "🔁 ထပ်မတင်: ဖွင့်" if STATE.get("dedup_enabled", True) else "🔁 ထပ်မတင်: ပိတ်"
    aead_btn = "🛡 AEAD: ဦးစားပေး" if STATE.get("prefer_aead", True) else "🛡 AEAD: အားလုံး"
    multi_btn = "📡 2xPing: ဖွင့်" if STATE.get("multi_ping", True) else "📡 1xPing: မြန်"
    repl_btn = "🗑 အဟောင်းဖျက်: ဖွင့်" if STATE.get("replace_old_post", False) else "➕ အဟောင်းထား"
    max_p = STATE.get("max_ping_ms")
    max_btn = f"🎯 အများဆုံး:{max_p}ms" if max_p is not None else "🎯 အများဆုံး: အကန့်မရှိ"

    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("⚡ ၂ ခု တင်မည်", callback_data="act:post:auto"),
                InlineKeyboardButton("🚀 အမြန်ဆုံး ၂ ခု", callback_data="act:post:best"),
            ],
            [
                InlineKeyboardButton("🇸🇬 စင်ကာပူ ၂ ခု", callback_data="act:post:sg"),
                InlineKeyboardButton("🇯🇵 ဂျပန် ၂ ခု", callback_data="act:post:jp"),
            ],
            [
                InlineKeyboardButton("🔍 စမ်းကြည့်မည်", callback_data="act:preview:auto"),
                InlineKeyboardButton("📊 Ping စာရင်း", callback_data="act:stats"),
            ],
            [
                InlineKeyboardButton(sched_btn, callback_data="act:toggle_sched"),
                InlineKeyboardButton(max_btn, callback_data="act:cycle_max_ping"),
            ],
            [
                InlineKeyboardButton(ping_btn, callback_data="act:toggle_ping"),
                InlineKeyboardButton(multi_btn, callback_data="act:toggle_multi"),
            ],
            [
                InlineKeyboardButton(aead_btn, callback_data="act:toggle_aead"),
                InlineKeyboardButton(dedup_btn, callback_data="act:toggle_dedup"),
            ],
            [
                InlineKeyboardButton(repl_btn, callback_data="act:toggle_replace"),
                InlineKeyboardButton("📄 Live ထုတ်ယူ", callback_data="act:export_live"),
            ],
        ]
    )


def build_panel_text() -> str:
    now_mmt = datetime.now(TZ)
    _, period_desc = get_period_code(now_mmt)
    rem_min = max(0, int(NEXT_RUN_TS - time.time())) // 60
    sched_label = (
        "နေ့စဉ် 08:00 & 13:00 MMT"
        if STATE.get("schedule_mode") == "daily_8_13"
        else f"{int(STATE.get('interval_seconds', 21600)) // 3600} နာရီခြား"
    )
    last_ms = f"{STATE['last_ping_ms']:.0f}ms" if STATE.get("last_ping_ms") is not None else "—"
    max_p = STATE.get("max_ping_ms")
    max_str = f"{max_p}ms" if max_p is not None else "အကန့်မရှိ"

    return (
        "🎛 <b>ထိန်းချုပ်ခလုတ်ခုံ (Admin)</b>\n"
        f"🕒 အချိန် (MMT): <code>{html.escape(now_mmt.strftime('%Y-%m-%d %I:%M %p'))}</code>\n"
        f"🧭 အချိန်ပိုင်း: <code>{html.escape(period_desc)}</code>\n"
        f"📢 Channel: <code>{html.escape(str(CHANNEL_ID))}</code> • တစ်ခါပို့: <code>၂ ခု</code>\n"
        f"🗓 အစီအစဉ်: <code>{html.escape(sched_label)}</code> (~<code>{rem_min} မိနစ်</code> ကျန်)\n"
        f"🎯 Max Ping: <code>{max_str}</code> • နောက်ဆုံး Ping: <code>{last_ms}</code>\n"
        f"📦 ပို့ပြီးအတွဲ: <code>{STATE.get('total_posts', 0)}</code> • နောက်ဆုံး: <code>{html.escape(str(STATE.get('last_post_mmt', '—')))}</code>"
    )


async def execute_channel_post(bot: Bot, mode: str = "auto", ignore_cooldown: bool = False) -> tuple[bool, str]:
    now_ts = time.time()
    cd = int(STATE.get("cooldown_seconds", 60))
    if not ignore_cooldown and (now_ts - float(STATE.get("last_post_ts", 0.0))) < cd:
        wait_s = int(cd - (now_ts - float(STATE.get("last_post_ts", 0.0))))
        return False, f"ခဏစောင့်ပါ ({wait_s} စက္ကန့် ကျန်သေးသည်)"

    now_mmt = datetime.now(TZ)
    keys = fetch_ss_keys(SUB_URLS)
    picked = pick_two_keys_by_mode(keys, mode, now_mmt)

    if not picked:
        return False, "သင့်တော်တဲ့ ss:// key မတွေ့ပါ။"

    if STATE.get("replace_old_post") and STATE.get("last_channel_msg_id"):
        try:
            await bot.delete_message(chat_id=CHANNEL_ID, message_id=int(STATE["last_channel_msg_id"]))
        except Exception as e:
            logging.warning("Could not delete old post: %s", e)

    msg_html = format_engaging_channel_post(picked, mode, now_mmt)
    sent = await bot.send_message(
        chat_id=CHANNEL_ID,
        text=msg_html,
        parse_mode="HTML",
        disable_web_page_preview=True,
    )

    pings = [ms for _, _, ms in picked if ms is not None]
    best_ms = min(pings) if pings else None

    STATE["last_channel_msg_id"] = sent.message_id
    STATE["last_post_ts"] = now_ts
    STATE["last_post_mmt"] = now_mmt.strftime("%m-%d %I:%M %p")
    STATE["last_ping_ms"] = best_ms
    STATE["total_posts"] = int(STATE.get("total_posts", 0)) + 1

    posted_list = list(STATE.get("posted_hashes", []))
    for k, _, _ in picked:
        posted_list.append(key_hash(k))
    STATE["posted_hashes"] = posted_list[-500:]
    save_state(STATE)

    ms_text = f" (အမြန်ဆုံး {best_ms:.0f}ms)" if best_ms is not None else ""
    return True, f"Key {len(picked)} ခု တင်ပြီးပါပြီ{ms_text}"


async def scheduled_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        ok, info = await execute_channel_post(context.bot, mode="auto", ignore_cooldown=True)
        logging.info("Scheduled post -> ok=%s info=%s", ok, info)
    except Exception as e:
        logging.error("Scheduled post error: %s", e)
    finally:
        sync_schedule_jobs(context)


async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    if update.effective_user.id != ADMIN_USER_ID:
        return
    await update.message.reply_text(
        build_panel_text(),
        reply_markup=build_panel_keyboard(),
        parse_mode="HTML",
    )


async def now_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    if update.effective_user.id != ADMIN_USER_ID:
        return
    ok, info = await execute_channel_post(context.bot, mode="auto", ignore_cooldown=True)
    await update.message.reply_text(
        f"✅ {html.escape(info)}" if ok else f"⚠️ {html.escape(info)}",
        reply_markup=build_panel_keyboard(),
        parse_mode="HTML",
    )


async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not query.from_user:
        return
    if query.from_user.id != ADMIN_USER_ID:
        await query.answer("ခွင့်ပြုချက် မရှိပါ။", show_alert=True)
        return

    await query.answer()
    data = query.data or ""

    try:
        if data.startswith("act:post:"):
            mode = data.split(":", 2)[2]
            ok, info = await execute_channel_post(context.bot, mode=mode, ignore_cooldown=False)
            status_line = f"✅ <b>{html.escape(info)}</b>" if ok else f"⚠️ <b>{html.escape(info)}</b>"
            await query.edit_message_text(
                f"{status_line}\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

        elif data.startswith("act:preview:"):
            mode = data.split(":", 2)[2]
            now_mmt = datetime.now(TZ)
            keys = fetch_ss_keys(SUB_URLS)
            picked = pick_two_keys_by_mode(keys, mode, now_mmt)
            if not picked:
                preview_box = "⚠️ Key မတွေ့ရှိပါ။"
            else:
                parts = ["🔎 <b>စမ်းကြည့်ရန် (၂ ခု)</b>"]
                for i, (k, tag, ms) in enumerate(picked, start=1):
                    ms_s = f" • {ms:.0f}ms" if ms is not None else ""
                    parts.append(f"#{i} <b>{html.escape(tag)}{html.escape(ms_s)}</b>\n<code>{html.escape(k)}</code>")
                preview_box = "\n".join(parts)
            await query.edit_message_text(
                f"{preview_box}\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

        elif data == "act:stats":
            keys = fetch_ss_keys(SUB_URLS)
            ping_map = ping_keys_map(keys)
            alive_vals = [v for v in ping_map.values() if v is not None]
            best_ms = f"{min(alive_vals):.0f}ms" if alive_vals else "—"
            avg_ms = f"{sum(alive_vals) / len(alive_vals):.0f}ms" if alive_vals else "—"
            sg_live = sum(1 for k in keys if match_keywords(k, MORNING_KEYWORDS) and ping_map.get(k) is not None)
            jp_live = sum(1 for k in keys if match_keywords(k, AFTERNOON_KEYWORDS) and ping_map.get(k) is not None)
            aead_live = sum(1 for k in keys if is_aead_cipher(k) and ping_map.get(k) is not None)

            stats_box = (
                "📊 <b>Ping နှင့် Subscription စာရင်း</b>\n"
                f"• စုစုပေါင်း SS: <code>{len(keys)}</code> • လိုင်းမိ: <code>{len(alive_vals)}</code>\n"
                f"• အမြန်ဆုံး: <code>{best_ms}</code> • ပျမ်းမျှ: <code>{avg_ms}</code>\n"
                f"• SG လိုင်းမိ: <code>{sg_live}</code> • JP လိုင်းမိ: <code>{jp_live}</code> • AEAD: <code>{aead_live}</code>"
            )
            await query.edit_message_text(
                f"{stats_box}\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

        elif data == "act:toggle_sched":
            if STATE.get("schedule_mode") == "interval":
                cycle = [3600, 10800, 21600, 43200]
                cur = int(STATE.get("interval_seconds", 21600))
                idx = cycle.index(cur) if cur in cycle else -1
                if idx + 1 < len(cycle):
                    STATE["interval_seconds"] = cycle[idx + 1]
                else:
                    STATE["schedule_mode"] = "daily_8_13"
            else:
                STATE["schedule_mode"] = "interval"
                STATE["interval_seconds"] = 3600

            save_state(STATE)
            sync_schedule_jobs(context)
            await query.edit_message_text(
                f"🗓 အချိန်အစီအစဉ် ပြောင်းလဲပြီးပါပြီ။\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

        elif data == "act:cycle_max_ping":
            thresholds = [250, 400, 600, None]
            cur = STATE.get("max_ping_ms")
            idx = thresholds.index(cur) if cur in thresholds else -1
            STATE["max_ping_ms"] = thresholds[(idx + 1) % len(thresholds)]
            save_state(STATE)
            await query.edit_message_text(
                f"🎯 Max Ping ကန့်သတ်ချက် ပြောင်းပြီးပါပြီ။\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

        elif data == "act:toggle_ping":
            STATE["ping_enabled"] = not bool(STATE.get("ping_enabled", True))
            save_state(STATE)
            label = "ဖွင့်" if STATE["ping_enabled"] else "ပိတ်"
            await query.edit_message_text(
                f"🏓 Ping စစ်ဆေးမှုကို <b>{label}</b> ထားပါပြီ။\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

        elif data == "act:toggle_multi":
            STATE["multi_ping"] = not bool(STATE.get("multi_ping", True))
            save_state(STATE)
            label = "၂ ကြိမ် ပျမ်းမျှ" if STATE["multi_ping"] else "၁ ကြိမ် မြန်"
            await query.edit_message_text(
                f"📡 Ping တိုင်းတာမှု: <b>{label}</b>\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

        elif data == "act:toggle_aead":
            STATE["prefer_aead"] = not bool(STATE.get("prefer_aead", True))
            save_state(STATE)
            label = "AEAD ဦးစားပေး" if STATE["prefer_aead"] else "Cipher အားလုံး"
            await query.edit_message_text(
                f"🛡 Encryption ရွေးချယ်မှု: <b>{label}</b>\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

        elif data == "act:toggle_dedup":
            STATE["dedup_enabled"] = not bool(STATE.get("dedup_enabled", True))
            save_state(STATE)
            label = "ဖွင့်" if STATE["dedup_enabled"] else "ပိတ်"
            await query.edit_message_text(
                f"🔁 ထပ်မတင်စနစ်ကို <b>{label}</b> ထားပါပြီ။\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

        elif data == "act:toggle_replace":
            STATE["replace_old_post"] = not bool(STATE.get("replace_old_post", False))
            save_state(STATE)
            label = "ဖွင့်" if STATE["replace_old_post"] else "ပိတ်"
            await query.edit_message_text(
                f"🗑 Post ဟောင်းဖျက်စနစ်ကို <b>{label}</b> ထားပါပြီ။\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

        elif data == "act:export_live":
            keys = fetch_ss_keys(SUB_URLS)
            ping_map = ping_keys_map(keys)
            live_keys = [k for k in keys if ping_map.get(k) is not None]
            live_keys.sort(key=lambda k: ping_map.get(k) or 999999)

            if not live_keys:
                await query.edit_message_text(
                    f"⚠️ လက်ရှိ လိုင်းမိတဲ့ ss:// key မတွေ့ပါ။\n\n{build_panel_text()}",
                    reply_markup=build_panel_keyboard(),
                    parse_mode="HTML",
                )
                return

            buf = io.BytesIO(("\n".join(live_keys) + "\n").encode("utf-8"))
            buf.name = "live_ss_keys.txt"
            await context.bot.send_document(
                chat_id=ADMIN_USER_ID,
                document=buf,
                caption=f"လိုင်းမိ SS Key များ: {len(live_keys)}/{len(keys)}",
            )
            await query.edit_message_text(
                f"📄 လိုင်းမိ key <b>{len(live_keys)}</b> ခုကို DM ထဲ ပို့ပေးလိုက်ပါပြီ။\n\n{build_panel_text()}",
                reply_markup=build_panel_keyboard(),
                parse_mode="HTML",
            )

    except Exception as e:
        logging.error("Button action failed: %s", e)
        await query.edit_message_text(
            f"❌ <code>{html.escape(str(e))}</code>\n\n{build_panel_text()}",
            reply_markup=build_panel_keyboard(),
            parse_mode="HTML",
        )


async def error_handler(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    err = context.error
    if "Conflict" in str(err):
        logging.warning("409 Conflict: Another bot instance is polling with this token.")
        return
    logging.error("Unhandled bot error: %s", err)


def main() -> None:
    app = ApplicationBuilder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start_cmd))
    app.add_handler(CommandHandler("menu", start_cmd))
    app.add_handler(CommandHandler("now", now_cmd))
    app.add_handler(CallbackQueryHandler(button_handler))
    app.add_error_handler(error_handler)

    sync_schedule_jobs(app)
    logging.info("Burmese Panel 2-Key SS Bot started -> channel=%s", CHANNEL_ID)
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
