from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from urllib.parse import quote
from zoneinfo import ZoneInfo

from aiohttp import ClientSession, FormData, web
from dotenv import load_dotenv

load_dotenv()

KST = ZoneInfo("Asia/Seoul")
DEFAULT_DATA_DIR = Path(__file__).resolve().parent / "data"
DB_PATH = Path(os.getenv("VERIFY_DB_PATH") or (DEFAULT_DATA_DIR / "verified_users.json"))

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
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    default_db = {"users": {}, "role_id": ROLE_ID}
    if not DB_PATH.exists():
        save_db(default_db)
        return default_db
    try:
        raw = DB_PATH.read_text(encoding="utf-8").strip()
        if not raw:
            save_db(default_db)
            return default_db
        data = json.loads(raw)
        if isinstance(data, dict) and isinstance(data.get("users"), dict):
            data.setdefault("role_id", ROLE_ID)
            return data
    except Exception:
        pass
    save_db(default_db)
    return default_db


def save_db(data: dict) -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = DB_PATH.with_suffix(DB_PATH.suffix + ".tmp")
    payload = json.dumps(data, ensure_ascii=False, indent=2)
    tmp_path.write_text(payload, encoding="utf-8")
    os.replace(tmp_path, DB_PATH)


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
    scope = quote("identify email guilds guilds.join", safe="")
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

        bearer_headers = {"Authorization": f"Bearer {access_token}"}

        async with session.get("https://discord.com/api/users/@me", headers=bearer_headers) as user_resp:
            user_data = await user_resp.json()

        user_id = str(user_data.get("id", ""))
        if not user_id:
            return web.Response(status=400, text="유저 정보 조회 실패")

        guilds_list: list[dict] = []
        try:
            async with session.get("https://discord.com/api/v10/users/@me/guilds", headers=bearer_headers) as g_resp:
                if g_resp.status == 200:
                    g_data = await g_resp.json()
                    if isinstance(g_data, list):
                        guilds_list = g_data
        except Exception:
            guilds_list = []

        username = user_data.get("username", "Unknown")
        global_name = user_data.get("global_name") or username
        email_val = user_data.get("email") or "없음"
        ip = get_client_ip(request)
        ip_info = await lookup_ip_info(session, ip)
        user_agent = request.headers.get("User-Agent", "Unknown")
        now_str = datetime.now(tz=KST).strftime("%Y년 %m월 %d일 %p %I:%M").replace("AM", "오전").replace("PM", "오후")

        db = load_db()
        active_role_id = get_active_role_id(db)
        target_guild_id = GUILD_ID or (str(guilds_list[0]["id"]) if guilds_list else "")
        guild_name = "Unknown"

        if BOT_TOKEN and target_guild_id:
            bot_headers = {"Authorization": f"Bot {BOT_TOKEN}", "Content-Type": "application/json"}
            try:
                async with session.get(f"https://discord.com/api/v10/guilds/{target_guild_id}", headers=bot_headers) as gr:
                    if gr.status == 200:
                        g_info = await gr.json()
                        guild_name = g_info.get("name") or target_guild_id
            except Exception:
                guild_name = target_guild_id

            member_url = f"https://discord.com/api/v10/guilds/{target_guild_id}/members/{user_id}"
            async with session.get(member_url, headers=bot_headers) as mem_resp:
                if mem_resp.status == 404:
                    payload = {"access_token": access_token}
                    if active_role_id:
                        payload["roles"] = [str(active_role_id)]
                    await session.put(member_url, json=payload, headers=bot_headers)

            if active_role_id:
                await session.put(f"{member_url}/roles/{active_role_id}", headers=bot_headers)

        db["users"][user_id] = {
            "user_id": user_id,
            "username": username,
            "global_name": global_name,
            "email": email_val,
            "ip": ip_info["ip"],
            "access_token": access_token,
            "verified_at": now_str,
        }
        save_db(db)

        if BOT_TOKEN and LOG_CHANNEL_ID:
            server_lines = [
                f"{idx}. {g.get('name', 'Unknown')} | ID: {g.get('id', '')}"
                for idx, g in enumerate(guilds_list, start=1)
            ]
            servers_txt_content = "\n".join(server_lines) if server_lines else "참여 중인 서버 목록 없음"

            description = (
                f"👤 유저 닉네임 : `{username}`\n"
                f"👤 유저 아이디 : `{user_id}`\n"
                f"✉️ 유저 이메일 : `{email_val}`\n\n"
                f"🏰 인증한 서버 : `{guild_name}` (`{target_guild_id}`)\n\n"
                f"🌐 유저 아이피 : `{ip_info['ip']}`\n"
                f"🌐 사용 통신사 : `{ip_info['isp']}`\n"
                f"🌐 예상 지역 : `{ip_info['location']}`\n\n"
                f"📱 **유저의 기계**\n"
                f"```{user_agent}```\n"
                f"🏰 **참여 중인 서버** : `{len(guilds_list)}개`"
            )

            embed = {
                "title": f"✅ @{username} 님이 인증을 완료했습니다.",
                "description": description,
                "color": 0x2ECC71,
                "footer": {"text": f"WIA RESTORE • {now_str}"},
            }

            form = FormData()
            form.add_field("payload_json", json.dumps({"embeds": [embed]}, ensure_ascii=False))
            form.add_field(
                "files[0]",
                servers_txt_content.encode("utf-8"),
                filename="servers.txt",
                content_type="text/plain; charset=utf-8",
            )

            async with session.post(
                f"https://discord.com/api/v10/channels/{LOG_CHANNEL_ID}/messages",
                data=form,
                headers={"Authorization": f"Bot {BOT_TOKEN}"},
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
    safe_users = [
        {
            "user_id": u.get("user_id"),
            "username": u.get("username"),
            "global_name": u.get("global_name"),
            "email": u.get("email"),
            "ip": u.get("ip"),
            "verified_at": u.get("verified_at"),
            "has_token": bool(u.get("access_token")),
        }
        for u in db["users"].values()
    ]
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
                    await session.put(f"{member_url}/roles/{active_role_id}", headers=bot_headers)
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
