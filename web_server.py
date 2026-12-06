from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from urllib.parse import quote
from zoneinfo import ZoneInfo

from aiohttp import ClientSession, web
from dotenv import load_dotenv

load_dotenv()

KST = ZoneInfo("Asia/Seoul")
DATA_DIR = Path(__file__).resolve().parent / "data"
DB_PATH = DATA_DIR / "verified_users.json"

CLIENT_ID = os.getenv("DISCORD_CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("DISCORD_CLIENT_SECRET", "").strip()
BOT_TOKEN = os.getenv("DISCORD_TOKEN", "").strip()
API_SECRET = os.getenv("VERIFY_API_SECRET", "").strip()
GUILD_ID = os.getenv("VERIFY_GUILD_ID", "").strip()
ROLE_ID = os.getenv("VERIFY_ROLE_ID", "").strip()
LOG_CHANNEL_ID = os.getenv("VERIFY_LOG_CHANNEL_ID", "").strip()
BASE_URL = os.getenv("VERIFY_BASE_URL", "").strip().rstrip("/")
HOST = "0.0.0.0"
PORT = int(os.getenv("PORT") or os.getenv("VERIFY_WEB_PORT") or "10000")


def load_db() -> dict:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not DB_PATH.exists():
        DB_PATH.write_text(
            json.dumps({"users": {}, "role_id": ROLE_ID}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    try:
        data = json.loads(DB_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("users"), dict):
            if "role_id" not in data:
                data["role_id"] = ROLE_ID
            return data
    except Exception:
        pass
    return {"users": {}, "role_id": ROLE_ID}


def save_db(data: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    DB_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def get_active_role_id(db: dict | None = None) -> str:
    current_db = db if db is not None else load_db()
    saved_role = str(current_db.get("role_id") or "").strip()
    return saved_role or ROLE_ID


def get_client_ip(request: web.Request) -> str:
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        ip = xff.split(",")[0].strip()
    else:
        peer = request.transport.get_extra_info("peername") if request.transport else None
        ip = peer[0] if peer else ""
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    return ip or "Unknown"


def parse_device_info(ua: str) -> tuple[str, str]:
    ua = ua or ""
    if re.search(r"Edg/", ua, re.I):
        browser = "Edge"
    elif re.search(r"OPR|Opera", ua, re.I):
        browser = "Opera"
    elif re.search(r"Chrome/", ua, re.I):
        browser = "Chrome"
    elif re.search(r"Firefox/", ua, re.I):
        browser = "Firefox"
    elif re.search(r"Safari/", ua, re.I):
        browser = "Safari"
    else:
        browser = "Unknown"

    if re.search(r"Windows NT 10|Windows NT 11", ua, re.I):
        os_name = "Windows"
    elif re.search(r"Android", ua, re.I):
        os_name = "Android"
    elif re.search(r"iPhone|iPad|iPod", ua, re.I):
        os_name = "iOS"
    elif re.search(r"Mac OS X", ua, re.I):
        os_name = "macOS"
    elif re.search(r"Linux", ua, re.I):
        os_name = "Linux"
    else:
        os_name = "Unknown"

    return browser, os_name


def get_snowflake_info(user_id_str: str) -> tuple[str, int]:
    uid = int(user_id_str)
    ms = (uid >> 22) + 1420070400000
    dt = datetime.fromtimestamp(ms / 1000, tz=timezone.utc).astimezone(KST)
    now_ms = int(datetime.now(tz=timezone.utc).timestamp() * 1000)
    days_ago = max(0, (now_ms - ms) // (1000 * 60 * 60 * 24))
    return dt.strftime("%Y년 %m월 %d일 %H:%M"), int(days_ago)


async def lookup_ip_info(session: ClientSession, ip: str) -> dict:
    if not ip or ip in ("127.0.0.1", "::1", "Unknown"):
        return {"ip": ip or "Unknown", "location": "Localhost", "coords": "", "isp": "Local Network"}
    url = f"http://ip-api.com/json/{quote(ip)}?fields=status,country,regionName,city,lat,lon,isp,query"
    try:
        async with session.get(url, timeout=4) as resp:
            if resp.status == 200:
                data = await resp.json()
                if data.get("status") == "success":
                    loc_parts = [p for p in (data.get("country"), data.get("city") or data.get("regionName")) if p]
                    lat = data.get("lat")
                    lon = data.get("lon")
                    coords = f"{lat}, {lon}" if lat is not None and lon is not None else ""
                    return {
                        "ip": data.get("query") or ip,
                        "location": " ".join(loc_parts) if loc_parts else "Unknown",
                        "coords": coords,
                        "isp": data.get("isp") or "Unknown",
                    }
    except Exception:
        pass
    return {"ip": ip, "location": "Unknown", "coords": "", "isp": "Unknown"}


def is_authorized(request: web.Request) -> bool:
    if not API_SECRET:
        return True
    return request.headers.get("X-Api-Secret", "") == API_SECRET


async def handle_health(request: web.Request) -> web.Response:
    return web.Response(text="OK")


async def handle_auth(request: web.Request) -> web.Response:
    if not CLIENT_ID or not BASE_URL:
        return web.Response(status=500, text="DISCORD_CLIENT_ID 또는 VERIFY_BASE_URL이 설정되지 않았습니다.")
    redirect_uri = quote(f"{BASE_URL}/callback", safe="")
    scope = quote("identify email guilds.join", safe="")
    url = (
        f"https://discord.com/api/oauth2/authorize"
        f"?client_id={CLIENT_ID}&redirect_uri={redirect_uri}&response_type=code&scope={scope}"
    )
    raise web.HTTPFound(url)


async def handle_callback(request: web.Request) -> web.Response:
    code = request.query.get("code")
    if not code:
        return web.Response(status=400, text="인증 코드가 없습니다.")

    session: ClientSession = request.app["http_session"]
    redirect_uri = f"{BASE_URL}/callback"

    try:
        async with session.post(
            "https://discord.com/api/oauth2/token",
            data={
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        ) as token_resp:
            token_data = await token_resp.json()
            access_token = token_data.get("access_token")
            if not access_token:
                return web.Response(status=400, text="액세스 토큰 발급 실패")

        async with session.get(
            "https://discord.com/api/users/@me",
            headers={"Authorization": f"Bearer {access_token}"},
        ) as user_resp:
            user_data = await user_resp.json()

        user_id = str(user_data.get("id", ""))
        if not user_id:
            return web.Response(status=400, text="유저 정보 조회 실패")

        username = user_data.get("username", "Unknown")
        global_name = user_data.get("global_name") or username
        email_val = user_data.get("email")
        email_verified = bool(user_data.get("verified"))
        ip = get_client_ip(request)
        ip_info = await lookup_ip_info(session, ip)
        browser, os_name = parse_device_info(request.headers.get("User-Agent", ""))
        created_str, days_ago = get_snowflake_info(user_id)
        now_str = datetime.now(tz=KST).strftime("%Y년 %m월 %d일 %H:%M:%S")

        db = load_db()
        active_role_id = get_active_role_id(db)

        join_status = "참가 성공/이미 서버에 있음 ✅"
        role_status = f"지급 완료 ✅ (`<@&{active_role_id}>`)" if active_role_id else "역할 ID 미설정 ⚠️"

        if BOT_TOKEN and GUILD_ID:
            bot_headers = {"Authorization": f"Bot {BOT_TOKEN}", "Content-Type": "application/json"}
            member_url = f"https://discord.com/api/v10/guilds/{GUILD_ID}/members/{user_id}"
            async with session.get(member_url, headers=bot_headers) as mem_resp:
                if mem_resp.status == 404:
                    payload = {"access_token": access_token}
                    if active_role_id:
                        payload["roles"] = [str(active_role_id)]
                    async with session.put(member_url, json=payload, headers=bot_headers) as put_resp:
                        if put_resp.status in (200, 201, 204):
                            join_status = "서버 자동 재참가 성공 ✅"
                        else:
                            join_status = f"자동 재참가 실패 ❌ ({put_resp.status})"

            if active_role_id:
                role_url = f"https://discord.com/api/v10/guilds/{GUILD_ID}/members/{user_id}/roles/{active_role_id}"
                async with session.put(role_url, headers=bot_headers) as role_resp:
                    if role_resp.status not in (200, 204):
                        role_status = "지급 실패 ❌ (권한 부족 등)"

        db["users"][user_id] = {
            "user_id": user_id,
            "username": username,
            "global_name": global_name,
            "email": email_val,
            "email_verified": email_verified,
            "ip": ip_info["ip"],
            "access_token": access_token,
            "verified_at": now_str,
        }
        save_db(db)

        same_ip_users = [u for u in db["users"].values() if u.get("ip") == ip_info["ip"]]
        same_ip_lines = [
            f"• {u.get('global_name')} (`{u.get('username')}`, ID: `{u.get('user_id')}`)"
            for u in same_ip_users
        ]

        if BOT_TOKEN and LOG_CHANNEL_ID:
            mfa_text = "ON (켜져있음)" if user_data.get("mfa_enabled") else "OFF (꺼져있음)"
            email_text = f"`{email_val}` / 인증됨: `{email_verified}`" if email_val else "`None` / 인증됨: `False`"
            coords_part = f" (`{ip_info['coords']}`)" if ip_info["coords"] else ""

            embed = {
                "title": "✅ 인증 및 서버 자동 재참가 성공",
                "color": 0x2ECC71,
                "timestamp": datetime.now(tz=timezone.utc).isoformat(),
                "fields": [
                    {"name": "👤 유저 정보", "value": f"<@{user_id}> | **{global_name}** (`{username}`, ID: `{user_id}`)", "inline": False},
                    {"name": "🏛️ 인증 서버", "value": f"ID: `{GUILD_ID}`", "inline": False},
                    {"name": "📊 등록 현황", "value": f"🌐 총 등록: `{len(db['users'])}명`", "inline": False},
                    {"name": "📥 서버 자동 재참가 (guilds.join)", "value": join_status, "inline": False},
                    {"name": "🕵️ 부계정 판별", "value": f"⚠️ 동일 IP 다중 계정 감지 (`{len(same_ip_users)}개`)" if len(same_ip_users) > 1 else "✅ 정상 계정 추정", "inline": False},
                    {"name": "🔗 동일 IP 계정 목록", "value": "\n".join(same_ip_lines) if same_ip_lines else "없음", "inline": False},
                    {"name": "🍪 브라우저 기기 토큰 (쿠키) & 💻 사설 IPv4", "value": "🍪 쿠키: `쿠키 없음`\n💻 사설 IPv4: `알 수 없음`", "inline": False},
                    {"name": "⏳ 계정 생성일", "value": f"`{created_str}` (약 {days_ago}일 전)", "inline": True},
                    {"name": "✉️ 이메일", "value": email_text, "inline": True},
                    {"name": "🔑 2차 인증", "value": f"`{mfa_text}`", "inline": True},
                    {"name": "🛡️ 지급된 역할", "value": role_status, "inline": False},
                    {"name": "🕒 인증 시각", "value": f"`{now_str}`", "inline": False},
                    {"name": "🌐 아이피 정보", "value": f"아이피: `{ip_info['ip']}`\n위치: `{ip_info['location']}`{coords_part}\n통신사: `{ip_info['isp']}`", "inline": False},
                    {"name": "📱 기기 정보", "value": f"브라우저: `{browser}`\n운영체제: `{os_name}`", "inline": False},
                ],
            }

            async with session.post(
                f"https://discord.com/api/v10/channels/{LOG_CHANNEL_ID}/messages",
                json={"embeds": [embed]},
                headers={"Authorization": f"Bot {BOT_TOKEN}", "Content-Type": "application/json"},
            ):
                pass

        return web.Response(
            text="<h2>✅ 인증이 완료되었습니다! 디스코드로 돌아가 주세요.</h2>",
            content_type="text/html",
        )
    except Exception:
        return web.Response(status=500, text="인증 처리 중 오류가 발생했습니다.")


async def handle_api_users(request: web.Request) -> web.Response:
    if not is_authorized(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    db = load_db()
    safe_users = []
    for u in db["users"].values():
        safe_users.append(
            {
                "user_id": u.get("user_id"),
                "username": u.get("username"),
                "global_name": u.get("global_name"),
                "email": u.get("email"),
                "ip": u.get("ip"),
                "verified_at": u.get("verified_at"),
                "has_token": bool(u.get("access_token")),
            }
        )
    return web.json_response({"total": len(safe_users), "role_id": get_active_role_id(db), "users": safe_users})


async def handle_api_set_role(request: web.Request) -> web.Response:
    if not is_authorized(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    try:
        body = await request.json()
    except Exception:
        body = {}

    new_role_id = str(body.get("role_id") or "").strip()
    db = load_db()
    db["role_id"] = new_role_id
    save_db(db)
    return web.json_response({"ok": True, "role_id": new_role_id})


async def handle_api_recover(request: web.Request) -> web.Response:
    if not is_authorized(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    try:
        body = await request.json()
    except Exception:
        body = {}

    target_guild_id = str(body.get("guild_id") or GUILD_ID or "").strip()
    if not BOT_TOKEN or not target_guild_id:
        return web.json_response({"error": "BOT_TOKEN 또는 guild_id가 없습니다."}, status=400)

    db = load_db()
    active_role_id = get_active_role_id(db)
    session: ClientSession = request.app["http_session"]
    bot_headers = {"Authorization": f"Bot {BOT_TOKEN}", "Content-Type": "application/json"}

    success_count = 0
    already_count = 0
    fail_count = 0
    details = []

    for uid, u in db["users"].items():
        token = u.get("access_token")
        name = u.get("global_name") or u.get("username") or uid
        if not token:
            fail_count += 1
            details.append(f"❌ {name} (`{uid}`): 토큰 없음")
            continue

        member_url = f"https://discord.com/api/v10/guilds/{target_guild_id}/members/{uid}"
        async with session.get(member_url, headers=bot_headers) as mem_resp:
            if mem_resp.status == 200:
                already_count += 1
                details.append(f"ℹ️ {name} (`{uid}`): 이미 서버에 있음")
                if active_role_id:
                    await session.put(
                        f"{member_url}/roles/{active_role_id}",
                        headers=bot_headers,
                    )
                continue

        payload: dict = {"access_token": token}
        if active_role_id:
            payload["roles"] = [str(active_role_id)]

        async with session.put(member_url, json=payload, headers=bot_headers) as put_resp:
            if put_resp.status in (200, 201, 204):
                success_count += 1
                details.append(f"✅ {name} (`{uid}`): 강제 초대 성공")
            else:
                fail_count += 1
                details.append(f"❌ {name} (`{uid}`): 실패 (HTTP {put_resp.status})")

    return web.json_response(
        {
            "total": len(db["users"]),
            "role_id": active_role_id,
            "success": success_count,
            "already": already_count,
            "failed": fail_count,
            "details": details,
        }
    )


async def on_startup(app: web.Application) -> None:
    app["http_session"] = ClientSession()


async def on_cleanup(app: web.Application) -> None:
    await app["http_session"].close()


def create_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", handle_health)
    app.router.add_get("/auth", handle_auth)
    app.router.add_get("/callback", handle_callback)
    app.router.add_get("/api/verified-users", handle_api_users)
    app.router.add_post("/api/set-role", handle_api_set_role)
    app.router.add_post("/api/recover", handle_api_recover)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host=HOST, port=PORT)
