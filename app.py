import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from functools import wraps
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Flask, jsonify, render_template, request, session

app = Flask(__name__)

_DEFAULT_SALT = "encryptex_panel_salt_v1"
_ENV_PW = os.environ.get("PANEL_PASSWORD")
_EFFECTIVE_PW = _ENV_PW if _ENV_PW is not None else "Fahim1290"
_ADMIN_PW_HASH = hashlib.pbkdf2_hmac(
    "sha256",
    _EFFECTIVE_PW.encode("utf-8"),
    _DEFAULT_SALT.encode("utf-8"),
    200_000,
)

# Deterministic fallback secret for Vercel serverless multi-instance sessions
_FALLBACK_SECRET = hashlib.sha256(f"{_EFFECTIVE_PW}:{_DEFAULT_SALT}:session".encode("utf-8")).hexdigest()
app.secret_key = os.environ.get("SECRET_KEY") or _FALLBACK_SECRET
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(os.environ.get("VERCEL")),
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
)

_LOGIN_FAILS = {}  # ip -> [count, lock_until_ts]

EDGE_HMAC_KEY = os.environ.get("EDGE_HMAC_KEY", "EncryptexEdgeHmacSecret_2026_v1!")
EDGE_AES_KEY = os.environ.get("EDGE_AES_KEY", "EncXEdgeKey2026!")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BUNDLED_DATA_DIR = os.path.join(BASE_DIR, "data")
IS_VERCEL = bool(os.environ.get("VERCEL"))
DATA_DIR = "/tmp/encryptex_whitelist_data" if IS_VERCEL else BUNDLED_DATA_DIR
WHITELIST_FILE = os.path.join(DATA_DIR, "whitelist.json")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")

DEFAULT_SETTINGS = {
    "toast_denied_template": "[FF2E2E]ACCESS DENIED[-] | UID [FFD700]{UID}[-] [FFFFFF]NOT ON WHITELIST",
    "denied_template": "[FF2E2E]ACCESS DENIED[-] | UID [FFD700]{UID}[-] [FFFFFF]NOT ON WHITELIST[-]\n[C8D2DC]CONTACT SUPPORT TO ACTIVATE ACCESS[-]",
    "hippo_banner_text": "[b][c][00E5FF][  [FFFFFF]ENCRYPT X BYPASS[00E5FF]  ][/c][/b]\n\n[00FF00][b]ACCESS : VERIFIED  |  MODE : MOBILE[/b][-]\n\n[FFFFFF]System Shield [00E5FF][b]Active[/b][-] - Zero Detection.\n[CCCCCC]Dominate [FFD700][b]BR / CS[/b][-] with Clean Matchmaking!",
    "banner_url": "https://i.ibb.co.com/Sw3ZsZ0B/ee13b39e-5957-45fa-9a55-25be27595f73.png",
    "mail_title": "[000000][C]WELCOME TO ENCRYPT X BYPASS",
    "mail_body": (
        "[000000][b][c]#1 ENCRYPT X BYPASS SERVER[/c][/b]\n\n"
        "[000000][b]Play as a Mobile Player[/b]\n"
        "[111111]Appear as a genuine mobile player in all your matches and lobbies.\n\n"
        "[000000][b]BR / CS Fully Working[/b]\n"
        "[111111]Battle Royale & Clash Squad modes are fully supported and stable.\n\n"
        "[000000][b]No Blacklist / No Ban[/b]\n"
        "[111111]100% safe from bans and blacklists with our high-end protections.\n\n"
        "[000000][b]Dominate with Encrypt X Bypass[/b]\n"
        "[111111]Seamless matchmaking, zero detection, and absolute security."
    ),
    "mail_ob": "OB56",
    "discord_url": "https://discord.gg/ae9NXWdTpm",
    "tiktok_url": "https://www.tiktok.com/@encryptx.official",
    "free_access_mode": "false",
    "free_usernames": "",
    "free_expires_at": "",
}


def _ensure_data_dir():
    os.makedirs(DATA_DIR, exist_ok=True)
    if IS_VERCEL:
        for fname in ("whitelist.json", "settings.json"):
            dst = os.path.join(DATA_DIR, fname)
            src = os.path.join(BUNDLED_DATA_DIR, fname)
            if not os.path.exists(dst) and os.path.exists(src):
                shutil.copy2(src, dst)


CF_KV_URL = os.environ.get("CF_KV_URL", "https://bypass-protection.encryptx-guard.workers.dev/api/v1/admin/kv")
CF_KV_KEY = os.environ.get("CF_KV_KEY", "EncXPublish2026_SecretKey!")


def _kv_config():
    url = os.environ.get("KV_REST_API_URL") or os.environ.get("UPSTASH_REDIS_REST_URL")
    token = os.environ.get("KV_REST_API_TOKEN") or os.environ.get("UPSTASH_REDIS_REST_TOKEN")
    return (url.rstrip("/"), token) if (url and token) else (None, None)


def _kv_get(key: str):
    url, token = _kv_config()
    if url:
        try:
            req = urllib.request.Request(
                f"{url}/get/{key}",
                headers={"Authorization": f"Bearer {token}"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                raw = payload.get("result")
                return json.loads(raw) if isinstance(raw, str) else raw
        except Exception:
            pass
    if CF_KV_URL and CF_KV_KEY:
        try:
            req = urllib.request.Request(
                f"{CF_KV_URL}?key={urllib.parse.quote(key)}",
                headers={"X-Admin-Key": CF_KV_KEY, "User-Agent": "EncryptexPanel/1.0"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                if payload.get("ok"):
                    return payload.get("value")
        except Exception:
            pass
    return None


def _kv_set(key: str, value):
    url, token = _kv_config()
    if url:
        try:
            body = json.dumps(["SET", key, json.dumps(value, ensure_ascii=False)]).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
    if CF_KV_URL and CF_KV_KEY:
        try:
            body = json.dumps({"key": key, "value": value}, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(
                CF_KV_URL,
                data=body,
                headers={
                    "X-Admin-Key": CF_KV_KEY,
                    "Content-Type": "application/json",
                    "User-Agent": "EncryptexPanel/1.0",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status == 200
        except Exception:
            pass
    return False


def _gh_sync(rel_path: str, data_obj=None):
    token = os.environ.get("GITHUB_TOKEN")
    repo = os.environ.get("GITHUB_REPO", "h4xfahim/BYPASS-WEBSITE")
    if not token or not repo:
        return None
    api_url = f"https://api.github.com/repos/{repo}/contents/{rel_path}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "EncryptexPanel/1.0",
    }
    sha = None
    try:
        req = urllib.request.Request(api_url, headers=headers)
        with urllib.request.urlopen(req, timeout=4) as resp:
            meta = json.loads(resp.read().decode("utf-8"))
            sha = meta.get("sha")
            if data_obj is None and "content" in meta:
                raw = base64.b64decode(meta["content"]).decode("utf-8")
                return json.loads(raw)
    except Exception:
        if data_obj is None:
            return None

    if data_obj is not None:
        try:
            content_b64 = base64.b64encode(
                json.dumps(data_obj, indent=2, ensure_ascii=False).encode("utf-8")
            ).decode("ascii")
            body = {"message": f"chore: update {rel_path}", "content": content_b64}
            if sha:
                body["sha"] = sha
            req = urllib.request.Request(
                api_url,
                data=json.dumps(body).encode("utf-8"),
                headers={**headers, "Content-Type": "application/json"},
                method="PUT",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status in (200, 201)
        except Exception:
            return False
    return None


def load_uids():
    kv_data = _kv_get("encryptex:whitelist")
    if isinstance(kv_data, list):
        return kv_data
    gh_data = _gh_sync("data/whitelist.json")
    if isinstance(gh_data, list):
        return gh_data

    _ensure_data_dir()
    if not os.path.exists(WHITELIST_FILE):
        return []
    try:
        with open(WHITELIST_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_uids(items):
    _kv_set("encryptex:whitelist", items)
    _gh_sync("data/whitelist.json", items)
    _ensure_data_dir()
    with open(WHITELIST_FILE, "w", encoding="utf-8") as f:
        json.dump(items, f, indent=2, ensure_ascii=False)


def load_settings():
    merged = dict(DEFAULT_SETTINGS)
    kv_data = _kv_get("encryptex:settings")
    if isinstance(kv_data, dict):
        merged.update(kv_data)
        return merged
    gh_data = _gh_sync("data/settings.json")
    if isinstance(gh_data, dict):
        merged.update(gh_data)
        return merged

    _ensure_data_dir()
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                merged.update(data)
        except Exception:
            pass
    return merged


def save_settings(cfg):
    merged = dict(DEFAULT_SETTINGS)
    merged.update(cfg)
    _kv_set("encryptex:settings", merged)
    _gh_sync("data/settings.json", merged)
    _ensure_data_dir()
    with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(merged, f, indent=2, ensure_ascii=False)
    return merged


def is_expired(expiry_str: str) -> bool:
    s = (expiry_str or "").strip()
    if not s or s.upper() in ("LIFETIME", "N/A", "NONE", "UNLIMITED"):
        return False
    try:
        dt = datetime.strptime(s, "%Y-%m-%d").date()
        return dt < datetime.now().date()
    except Exception:
        return False


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("authed") or not session.get("sid"):
            return jsonify({"ok": False, "error": "Unauthorized"}), 401
        return fn(*args, **kwargs)
    return wrapper


# --- Edge Crypto & Protobuf Helpers (Matches LoginTlsProxy/edge_client.hpp) ---
def _hmac_sha256_hex(key: str, msg: str) -> str:
    return hmac.new(key.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


def _aes128_cbc_encrypt_hex(key_str: str, plaintext: str) -> str:
    key = key_str.encode("utf-8")[:16].ljust(16, b"\x00")
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext.encode("utf-8"), 16))
    return (iv + ct).hex()


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    v = n & 0xFFFFFFFFFFFFFFFF
    while v > 0x7F:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def _pb_varint(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


def _pb_bytes(field_num: int, buf: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(buf)) + buf


def _pb_str(field_num: int, s: str) -> bytes:
    return _pb_bytes(field_num, str(s or "").encode("utf-8"))


def _build_splash_proto_hex(banner_url: str, discord_url: str) -> str:
    inner = b"".join([
        _pb_bytes(1, _pb_varint(10, 75)),
        _pb_str(2, "default"),
        _pb_varint(3, 2301522512),
        _pb_str(4, "BYPASS BANNER"),
        _pb_varint(5, 2312052512),
        _pb_varint(6, 1747965600),
        _pb_varint(7, 1937324519),
        _pb_str(8, banner_url),
        _pb_str(10, discord_url),
        _pb_varint(17, 1),
        _pb_varint(27, 1),
    ])
    sub = _pb_bytes(1, inner)
    root = _pb_bytes(2, sub)
    return root.hex()


def _build_mail_item_bytes(cfg: dict, now_ts: int, send_ts: int, exp_ts: int) -> bytes:
    mail_id = 2009000000000000000 + (now_ts % 1000000)
    full_body = (
        f"{cfg['mail_body']}\n\n"
        f"[111111][b]Discord:[/b] [000000][url={cfg['discord_url']}][u]Click Here[/u][/url]\n"
        f"[111111][b]TikTok:[/b] [000000][url={cfg['tiktok_url']}][u]Click Here[/u][/url]"
    )
    return b"".join([
        _pb_varint(1, mail_id),
        _pb_varint(2, 0),
        _pb_str(3, cfg["mail_title"]),
        _pb_str(4, full_body),
        _pb_varint(7, send_ts),
        _pb_varint(8, 0),
        _pb_varint(9, 1),
        _pb_str(11, cfg["mail_ob"]),
        _pb_varint(15, exp_ts),
    ])


def _build_fallback_mail_proto_hex(cfg: dict, now_ts: int, send_ts: int, exp_ts: int) -> str:
    r1 = _pb_varint(1, 2000000000) + _pb_varint(2, 40)
    r2 = _pb_varint(1, 500000003) + _pb_varint(2, 1)
    f6_1 = _pb_bytes(1, _pb_bytes(1, _pb_bytes(1, r1) + _pb_bytes(1, r2)))
    item1 = b"".join([
        _pb_varint(1, 2008560216230987800),
        _pb_varint(2, 8),
        _pb_bytes(6, f6_1),
        _pb_varint(7, send_ts),
        _pb_str(11, cfg["mail_ob"]),
        _pb_varint(15, exp_ts),
    ])

    r3 = _pb_varint(1, 907105114) + _pb_varint(2, 1) + _pb_varint(3, 259200) + _pb_varint(6, 259200)
    f6_2 = _pb_bytes(1, _pb_bytes(1, _pb_bytes(1, r3)))
    item2 = b"".join([
        _pb_varint(1, 2008278233168644000),
        _pb_varint(2, 7),
        _pb_bytes(6, f6_2),
        _pb_varint(7, send_ts),
        _pb_str(11, cfg["mail_ob"]),
        _pb_varint(15, exp_ts),
    ])

    item3 = _build_mail_item_bytes(cfg, now_ts, send_ts, exp_ts)
    return b"".join([
        _pb_bytes(1, item1),
        _pb_bytes(1, item2),
        _pb_bytes(1, item3),
    ]).hex()


def _build_fake_ban_hex(now_ts: int) -> str:
    blacklist_info = _pb_varint(1, 1) + _pb_varint(2, 86400) + _pb_varint(3, now_ts)
    return (_pb_str(10, "http://82.26.74.193:9005") + _pb_bytes(12, blacklist_info)).hex()


# --- Web UI & Auth Routes ---
@app.route("/")
def index():
    authed = bool(session.get("authed") and session.get("sid"))
    cfg = load_settings()
    return render_template("index.html", authed=authed, settings=cfg)


@app.route("/login")
def login_redirect():
    return index()


@app.route("/api/login", methods=["POST"])
def api_login():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
    now = time.time()
    rec = _LOGIN_FAILS.get(ip)
    if rec and rec[1] > now:
        wait = int(rec[1] - now) + 1
        return jsonify({"ok": False, "error": f"Too many attempts. Try again in {wait}s"}), 429

    data = request.get_json(silent=True) or {}
    pw = str(data.get("password", ""))
    cand_hash = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), _DEFAULT_SALT.encode("utf-8"), 200_000)
    if hmac.compare_digest(cand_hash, _ADMIN_PW_HASH):
        _LOGIN_FAILS.pop(ip, None)
        session.clear()
        session.permanent = True
        session["authed"] = True
        session["sid"] = secrets.token_hex(16)
        return jsonify({"ok": True})

    fails = (rec[0] + 1) if rec else 1
    lock_until = (now + 60) if fails >= 5 else 0
    _LOGIN_FAILS[ip] = [0 if fails >= 5 else fails, lock_until]
    return jsonify({"ok": False, "error": "Invalid password"}), 403


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"ok": True})


@app.route("/health", methods=["GET"])
def api_health():
    return jsonify({"ok": True, "service": "whitelist-web", "vercel": IS_VERCEL})


# --- Settings Routes ---
@app.route("/api/settings", methods=["GET"])
@require_auth
def api_get_settings():
    return jsonify({"ok": True, "settings": load_settings()})


@app.route("/api/settings", methods=["PUT"])
@require_auth
def api_update_settings():
    data = request.get_json(silent=True) or {}
    allowed_keys = set(DEFAULT_SETTINGS.keys())
    clean = {k: str(v) for k, v in data.items() if k in allowed_keys and v is not None}
    saved = save_settings(clean)
    return jsonify({"ok": True, "settings": saved})


# --- Edge Client APIs ---
@app.route("/api/v1/free-config", methods=["POST"])
def api_edge_free_config():
    data = request.get_json(silent=True) or {}
    ts = int(data.get("ts") or 0)
    sig = str(data.get("sig", "")).strip()
    if not ts or not sig:
        return jsonify({"ok": False, "error": "missing_fields"}), 400
    if abs(int(time.time()) - ts) > 300:
        return jsonify({"ok": False, "error": "timestamp_skew"}), 403
    expected = _hmac_sha256_hex(EDGE_HMAC_KEY, f"free-config|{ts}")
    if not hmac.compare_digest(sig.lower(), expected.lower()):
        return jsonify({"ok": False, "error": "invalid_signature"}), 403
    cfg = load_settings()
    payload = json.dumps({
        "free_access_mode": str(cfg.get("free_access_mode", "false")).lower(),
        "free_usernames": str(cfg.get("free_usernames", "")),
        "free_expires_at": str(cfg.get("free_expires_at", "")),
    })
    return jsonify({"ok": True, "data": _aes128_cbc_encrypt_hex(EDGE_AES_KEY, payload)})


@app.route("/api/v1/whitelist/check", methods=["POST"])
def api_edge_whitelist_check():
    data = request.get_json(silent=True) or {}
    uid = str(data.get("uid", "")).strip()
    ts = int(data.get("ts") or 0)
    sig = str(data.get("sig", "")).strip()

    if not uid or not ts or not sig:
        return jsonify({"ok": False, "error": "missing_fields"}), 400
    if abs(int(time.time()) - ts) > 300:
        return jsonify({"ok": False, "error": "timestamp_skew"}), 403

    expected = _hmac_sha256_hex(EDGE_HMAC_KEY, f"{uid}|{ts}")
    if not hmac.compare_digest(sig.lower(), expected.lower()):
        return jsonify({"ok": False, "error": "invalid_signature"}), 403

    items = load_uids()
    allowed = False
    for it in items:
        if str(it.get("uid", "")).strip() == uid and not is_expired(str(it.get("expiry", "Lifetime"))):
            allowed = True
            break

    payload = json.dumps({"uid": uid, "allowed": allowed, "reason": "whitelisted" if allowed else "not_whitelisted"})
    return jsonify({"ok": True, "data": _aes128_cbc_encrypt_hex(EDGE_AES_KEY, payload)})


@app.route("/api/v1/game-content", methods=["POST"])
def api_edge_game_content():
    data = request.get_json(silent=True) or {}
    ts = int(data.get("ts") or 0)
    sig = str(data.get("sig", "")).strip()

    if not ts or not sig:
        return jsonify({"ok": False, "error": "missing_fields"}), 400
    if abs(int(time.time()) - ts) > 300:
        return jsonify({"ok": False, "error": "timestamp_skew"}), 403

    expected = _hmac_sha256_hex(EDGE_HMAC_KEY, f"content|{ts}")
    if not hmac.compare_digest(sig.lower(), expected.lower()):
        return jsonify({"ok": False, "error": "invalid_signature"}), 403

    cfg = load_settings()
    now_ts = int(time.time())
    send_ts = now_ts - 3600
    exp_ts = now_ts + 30 * 86400
    mail_bytes = _build_mail_item_bytes(cfg, now_ts, send_ts, exp_ts)
    payload = json.dumps({
        "splash_proto_hex": _build_splash_proto_hex(cfg["banner_url"], cfg["discord_url"]),
        "custom_mail_item_hex": mail_bytes.hex(),
        "fallback_mail_proto_hex": _build_fallback_mail_proto_hex(cfg, now_ts, send_ts, exp_ts),
        "hippo_banner_text": cfg["hippo_banner_text"],
        "denied_template": cfg["denied_template"],
        "toast_denied_template": cfg["toast_denied_template"],
        "fake_ban_hex": _build_fake_ban_hex(now_ts),
    }, ensure_ascii=False)
    return jsonify({"ok": True, "data": _aes128_cbc_encrypt_hex(EDGE_AES_KEY, payload)})


# --- Public & Admin UID Management Routes ---
@app.route("/api/whitelist.json", methods=["GET"])
def api_public_whitelist():
    items = load_uids()
    out = [
        {
            "uid": str(it.get("uid", "")).strip(),
            "expiry": str(it.get("expiry", "Lifetime")).strip() or "Lifetime",
        }
        for it in items
    ]
    resp = jsonify(out)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/uids", methods=["GET"])
@require_auth
def api_list_uids():
    items = load_uids()
    enriched = []
    for it in items:
        exp = str(it.get("expiry", "Lifetime")).strip() or "Lifetime"
        enriched.append({
            "uid": str(it.get("uid", "")).strip(),
            "name": str(it.get("name", "")).strip(),
            "region": str(it.get("region", "BD")).strip() or "BD",
            "expiry": exp,
            "expired": is_expired(exp),
            "created_at": it.get("created_at", ""),
        })
    return jsonify({"ok": True, "items": enriched})


def lookup_player_name(uid: str, region: str) -> str:
    api_tpl = os.environ.get(
        "PLAYER_INFO_API_URL",
        "https://free-ff-api-src-5plp.onrender.com/api/v1/account?region={region}&uid={uid}",
    )
    if not api_tpl:
        return f"Player ({region})"
    try:
        url = api_tpl.format(uid=uid, region=region.upper())
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read().decode("utf-8", errors="replace"))
                if isinstance(payload, dict):
                    basic = payload.get("basicInfo") or payload.get("AccountInfo") or payload
                    if isinstance(basic, dict):
                        nick = basic.get("nickname") or basic.get("AccountName") or basic.get("name")
                        if nick and str(nick).strip():
                            return str(nick).strip()
    except Exception:
        pass
    return f"Player ({region})"


@app.route("/api/lookup/<region>/<uid>", methods=["GET"])
@require_auth
def api_lookup_uid(region, uid):
    uid = str(uid).strip()
    region = str(region).strip().upper() or "BD"
    if not uid.isdigit() or len(uid) < 5:
        return jsonify({"ok": False, "name": ""}), 400
    return jsonify({"ok": True, "name": lookup_player_name(uid, region)})


@app.route("/api/uids", methods=["POST"])
@require_auth
def api_add_uid():
    data = request.get_json(silent=True) or {}
    uid = str(data.get("uid", "")).strip()
    region = str(data.get("region", "BD")).strip().upper() or "BD"
    expiry = str(data.get("expiry", "Lifetime")).strip() or "Lifetime"
    name = str(data.get("name", "")).strip() or lookup_player_name(uid, region)

    if not uid.isdigit() or len(uid) < 5:
        return jsonify({"ok": False, "error": "Enter a valid numeric UID (5+ digits)"}), 400

    items = load_uids()
    for it in items:
        if str(it.get("uid", "")).strip() == uid:
            it["name"] = name
            it["region"] = region
            it["expiry"] = expiry
            save_uids(items)
            return jsonify({"ok": True, "updated": True})

    items.insert(0, {
        "uid": uid,
        "name": name,
        "region": region,
        "expiry": expiry,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
    })
    save_uids(items)
    return jsonify({"ok": True, "created": True})


@app.route("/api/uids/<uid>/expire", methods=["POST"])
@require_auth
def api_expire_uid(uid):
    uid = str(uid).strip()
    items = load_uids()
    yesterday = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
    for it in items:
        if str(it.get("uid", "")).strip() == uid:
            it["expiry"] = yesterday
            save_uids(items)
            return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "UID not found"}), 404


@app.route("/api/uids/<uid>/extend", methods=["POST"])
@require_auth
def api_extend_uid(uid):
    uid = str(uid).strip()
    data = request.get_json(silent=True) or {}
    days = int(data.get("days", 30))
    items = load_uids()
    for it in items:
        if str(it.get("uid", "")).strip() == uid:
            base_date = datetime.now().date()
            cur = str(it.get("expiry", "")).strip()
            try:
                parsed = datetime.strptime(cur, "%Y-%m-%d").date()
                if parsed > base_date:
                    base_date = parsed
            except Exception:
                pass
            it["expiry"] = (base_date + timedelta(days=days)).strftime("%Y-%m-%d")
            save_uids(items)
            return jsonify({"ok": True, "expiry": it["expiry"]})
    return jsonify({"ok": False, "error": "UID not found"}), 404


@app.route("/api/uids/<uid>", methods=["DELETE"])
@require_auth
def api_delete_uid(uid):
    uid = str(uid).strip()
    items = load_uids()
    new_items = [it for it in items if str(it.get("uid", "")).strip() != uid]
    if len(new_items) == len(items):
        return jsonify({"ok": False, "error": "UID not found"}), 404
    save_uids(new_items)
    return jsonify({"ok": True})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5050"))
    app.run(host="0.0.0.0", port=port, debug=False)
