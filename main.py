import asyncio
import json
import os
import random
from aiohttp import web
from telethon import TelegramClient, events
from telethon.sessions import StringSession
from telethon.errors import SessionPasswordNeededError
from telethon.tl.functions import PingRequest

BOT_TOKEN = os.environ.get("BOT_TOKEN", "9043434611:AAHJjrrp1yqKH6Igc2aySRBSaQd9-QbWjE4")
HELPER_API_ID = int(os.environ.get("HELPER_API_ID", "123456"))
HELPER_API_HASH = os.environ.get("HELPER_API_HASH", "your_helper_api_hash")

# Cấu hình Auto Ping & Keep-Alive
MT_PING_INTERVAL = int(os.environ.get("MT_PING_INTERVAL", "60"))       # Ping Telegram mỗi 60s
HTTP_PORT = int(os.environ.get("PORT", "8080"))                         # Port health check
KEEPALIVE_URL = os.environ.get("KEEPALIVE_URL", "").strip()              # VD: https://app-cua-ban.onrender.com/health
HTTP_PING_INTERVAL = int(os.environ.get("HTTP_PING_INTERVAL", "240"))   # Tự ping URL mỗi 240s (4 phút)

DATA_FILE = "user_data.json"
bot_health = {
    "status": "starting",
    "last_mt_ping": None,
    "last_http_ping": None,
    "mt_ping_errors": 0,
}


def load_data() -> dict:
    if not os.path.exists(DATA_FILE):
        return {}
    with open(DATA_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_data(data: dict) -> None:
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def get_user(data: dict, user_id: int) -> dict:
    uid = str(user_id)
    if uid not in data:
        data[uid] = {
            "state": None,
            "temp": {},
            "api_id": None,
            "api_hash": None,
            "session": None,
            "groups": [],
        }
    return data[uid]


bot = TelegramClient("controller_bot_session", HELPER_API_ID, HELPER_API_HASH)
pending_clients: dict[int, dict] = {}


async def cleanup_pending(user_id: int):
    info = pending_clients.pop(user_id, None)
    if info and info.get("client"):
        try:
            await info["client"].disconnect()
        except Exception:
            pass


# --- LỚP 1: AUTO PING MTPROTO & AUTO RECONNECT ---
async def mtproto_keepalive_loop():
    while True:
        try:
            await asyncio.sleep(MT_PING_INTERVAL)
            if not bot.is_connected():
                bot_health["status"] = "reconnecting"
                await bot.connect()

            if not await bot.is_user_authorized():
                await bot.start(bot_token=BOT_TOKEN)

            ping_id = random.randint(10**9, 10**12 - 1)
            await bot(PingRequest(ping_id=ping_id))
            bot_health["status"] = "alive"
            bot_health["last_mt_ping"] = asyncio.get_running_loop().time()
        except asyncio.CancelledError:
            break
        except Exception as e:
            bot_health["status"] = "degraded"
            bot_health["mt_ping_errors"] += 1
            print(f"[AutoPing MTProto] Lỗi: {e}")
            try:
                await bot.disconnect()
                await asyncio.sleep(3)
                await bot.connect()
                if not await bot.is_user_authorized():
                    await bot.start(bot_token=BOT_TOKEN)
            except Exception as re_err:
                print(f"[AutoPing MTProto] Reconnect thất bại: {re_err}")


# --- LỚP 2: HTTP HEALTH SERVER + TỰ PING URL ---
async def handle_health(request):
    return web.json_response({
        "ok": True,
        "bot": bot_health,
    })


async def start_http_server():
    app = web.Application()
    app.router.add_get("/", handle_health)
    app.router.add_get("/health", handle_health)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", HTTP_PORT)
    await site.start()
    print(f"[KeepAlive HTTP] Đang lắng nghe tại 0.0.0.0:{HTTP_PORT}")
    return runner


async def external_http_ping_loop():
    if not KEEPALIVE_URL:
        return
    async with web.ClientSession() as session:
        while True:
            try:
                await asyncio.sleep(HTTP_PING_INTERVAL)
                async with session.get(KEEPALIVE_URL, timeout=15) as resp:
                    bot_health["last_http_ping"] = {
                        "url": KEEPALIVE_URL,
                        "status": resp.status,
                    }
            except asyncio.CancelledError:
                break
            except Exception as e:
                print(f"[KeepAlive HTTP] Ping {KEEPALIVE_URL} lỗi: {e}")


# --- CÁC LỆNH BOT ---
@bot.on(events.NewMessage(pattern=r"^/start$"))
async def cmd_start(event):
    data = load_data()
    u = get_user(data, event.sender_id)
    u["state"] = None
    save_data(data)
    await cleanup_pending(event.sender_id)

    await event.respond(
        "Chào bạn! Làm theo các bước sau để rải tin nhắn bằng **tài khoản (acc)**:\n\n"
        "1. Gõ `/login` → Nhập `api_id` và `api_hash` → Nhập số điện thoại & mã OTP (và mật khẩu 2FA nếu có) để lưu session.\n"
        "2. Gõ `/setgroup` → Gửi danh sách link/username group, **mỗi group 1 dòng**.\n"
        "3. **Chuyển tiếp (Forward)** tin nhắn cần rải cho bot, sau đó **Reply** tin nhắn vừa chuyển tiếp bằng lệnh `/rai` để rải toàn bộ group.\n"
        "4. Gõ `/status` để kiểm tra trạng thái Auto Ping & kết nối."
    )


@bot.on(events.NewMessage(pattern=r"^/status$"))
async def cmd_status(event):
    await event.respond(
        f"**Trạng thái Bot:** `{bot_health['status']}`\n"
        f"**Connected:** `{bot.is_connected()}`\n"
        f"**MTProto Ping Interval:** `{MT_PING_INTERVAL}s`\n"
        f"**Lỗi Ping tích lũy:** `{bot_health['mt_ping_errors']}`\n"
        f"**KeepAlive URL:** `{KEEPALIVE_URL or 'Chưa cấu hình'}`"
    )


@bot.on(events.NewMessage(pattern=r"^/login$"))
async def cmd_login(event):
    data = load_data()
    u = get_user(data, event.sender_id)
    u["state"] = "WAIT_API"
    u["temp"] = {}
    save_data(data)
    await cleanup_pending(event.sender_id)

    await event.respond(
        "Vui lòng nhập **api_id** và **api_hash** (cách nhau bởi dấu cách hoặc xuống dòng).\n"
        "Ví dụ:\n`12345678 0123456789abcdef0123456789abcdef`"
    )


@bot.on(events.NewMessage(pattern=r"^/setgroup$"))
async def cmd_setgroup(event):
    data = load_data()
    u = get_user(data, event.sender_id)
    if not u.get("session"):
        await event.respond("Bạn chưa đăng nhập acc. Hãy gõ `/login` trước nhé.")
        return

    u["state"] = "WAIT_GROUPS"
    save_data(data)
    await event.respond(
        "Vui lòng gửi **link group** hoặc `@username` group, **mỗi group 1 dòng**.\n"
        "Ví dụ:\n"
        "`https://t.me/ten_group_1`\n"
        "`https://t.me/ten_group_2`"
    )


@bot.on(events.NewMessage(pattern=r"^/rai$"))
async def cmd_rai(event):
    user_id = event.sender_id
    data = load_data()
    u = get_user(data, user_id)

    if not u.get("session") or not u.get("api_id") or not u.get("api_hash"):
        await event.respond("Chưa có session acc. Hãy chạy `/login` trước.")
        return

    groups = u.get("groups") or []
    if not groups:
        await event.respond("Chưa có danh sách group. Hãy chạy `/setgroup` trước.")
        return

    if not event.is_reply:
        await event.respond(
            "Hãy **chuyển tiếp (forward)** tin nhắn cho bot trước, rồi **reply** chính tin nhắn vừa chuyển tiếp bằng `/rai`."
        )
        return

    replied_msg = await event.get_reply_message()
    if not replied_msg:
        await event.respond("Không lấy được tin nhắn được reply. Vui lòng thử lại.")
        return

    status_msg = await event.respond(f"Đang bắt đầu rải tới {len(groups)} group bằng acc...")

    acc_client = TelegramClient(
        StringSession(u["session"]),
        int(u["api_id"]),
        u["api_hash"],
    )

    success = 0
    failed = []

    try:
        await acc_client.connect()
        if not await acc_client.is_user_authorized():
            await status_msg.edit("Session acc đã hết hạn hoặc không hợp lệ. Vui lòng chạy `/login` lại.")
            return

        caption_or_text = replied_msg.raw_text or ""
        media = replied_msg.media

        for grp in groups:
            try:
                entity = await acc_client.get_entity(grp)
                if media:
                    await acc_client.send_file(
                        entity,
                        file=media,
                        caption=caption_or_text,
                        formatting_entities=replied_msg.entities,
                    )
                else:
                    await acc_client.send_message(
                        entity,
                        message=caption_or_text,
                        formatting_entities=replied_msg.entities,
                    )
                success += 1
                await asyncio.sleep(2)
            except Exception as e:
                failed.append(f"{grp}: {e}")

    finally:
        await acc_client.disconnect()

    report = f"Hoàn tất rải! Thành công: **{success}/{len(groups)}** group."
    if failed:
        report += "\n\nLỗi ở một số group:\n" + "\n".join(failed[:10])
    await status_msg.edit(report)


@bot.on(events.NewMessage)
async def handle_flow_messages(event):
    if not event.text or event.text.startswith("/"):
        return

    user_id = event.sender_id
    data = load_data()
    u = get_user(data, user_id)
    state = u.get("state")

    if state == "WAIT_API":
        parts = event.text.strip().split()
        if len(parts) < 2 or not parts[0].isdigit():
            await event.respond(
                "Sai định dạng. Vui lòng nhập `api_id` (số) và `api_hash`, ví dụ:\n"
                "`12345678 0123456789abcdef0123456789abcdef`"
            )
            return

        u["temp"]["api_id"] = int(parts[0])
        u["temp"]["api_hash"] = parts[1].strip()
        u["state"] = "WAIT_PHONE"
        save_data(data)

        await event.respond(
            "Đã lưu `api_id` và `api_hash`.\n"
            "Bây giờ vui lòng nhập **số điện thoại** của acc (kèm mã quốc gia, ví dụ `+84912345678`):"
        )
        return

    if state == "WAIT_PHONE":
        phone = event.text.strip()
        api_id = u["temp"].get("api_id")
        api_hash = u["temp"].get("api_hash")

        await cleanup_pending(user_id)
        client = TelegramClient(StringSession(), api_id, api_hash)
        await client.connect()

        try:
            sent = await client.send_code_request(phone)
        except Exception as e:
            await client.disconnect()
            await event.respond(f"Không gửi được mã OTP: {e}\nVui lòng nhập lại số điện thoại:")
            return

        pending_clients[user_id] = {
            "client": client,
            "phone": phone,
            "phone_code_hash": sent.phone_code_hash,
        }
        u["state"] = "WAIT_OTP"
        save_data(data)

        await event.respond(
            "Đã gửi mã **OTP** tới tài khoản của bạn.\n"
            "Vui lòng nhập mã OTP (ví dụ nếu mã là `12345`, bạn có thể nhập `12345` hoặc `1 2 3 4 5`):"
        )
        return

    if state == "WAIT_OTP":
        pending = pending_clients.get(user_id)
        if not pending:
            u["state"] = None
            save_data(data)
            await event.respond("Phiên đăng nhập đã hết. Vui lòng gõ `/login` lại.")
            return

        code = event.text.replace(" ", "").strip()
        client = pending["client"]
        phone = pending["phone"]
        phone_code_hash = pending["phone_code_hash"]

        try:
            await client.sign_in(phone=phone, code=code, phone_code_hash=phone_code_hash)
        except SessionPasswordNeededError:
            u["state"] = "WAIT_2FA"
            save_data(data)
            await event.respond("Tài khoản có bật xác thực 2 bước (2FA). Vui lòng nhập **mật khẩu 2FA**:")
            return
        except Exception as e:
            await event.respond(f"Mã OTP chưa đúng hoặc lỗi: {e}\nVui lòng nhập lại mã OTP:")
            return

        session_str = client.session.save()
        u["api_id"] = u["temp"]["api_id"]
        u["api_hash"] = u["temp"]["api_hash"]
        u["session"] = session_str
        u["state"] = None
        u["temp"] = {}
        save_data(data)
        await cleanup_pending(user_id)

        await event.respond(
            "Đăng nhập thành công và đã lưu **session**!\n"
            "Tiếp theo hãy gõ `/setgroup` để cài đặt danh sách group."
        )
        return

    if state == "WAIT_2FA":
        pending = pending_clients.get(user_id)
        if not pending:
            u["state"] = None
            save_data(data)
            await event.respond("Phiên đăng nhập đã hết. Vui lòng gõ `/login` lại.")
            return

        password = event.text.strip()
        client = pending["client"]

        try:
            await client.sign_in(password=password)
        except Exception as e:
            await event.respond(f"Mật khẩu 2FA sai: {e}\nVui lòng nhập lại mật khẩu 2FA:")
            return

        session_str = client.session.save()
        u["api_id"] = u["temp"]["api_id"]
        u["api_hash"] = u["temp"]["api_hash"]
        u["session"] = session_str
        u["state"] = None
        u["temp"] = {}
        save_data(data)
        await cleanup_pending(user_id)

        await event.respond(
            "Đăng nhập 2FA thành công và đã lưu **session**!\n"
            "Tiếp theo hãy gõ `/setgroup` để cài đặt danh sách group."
        )
        return

    if state == "WAIT_GROUPS":
        lines = [line.strip() for line in event.text.splitlines() if line.strip()]
        if not lines:
            await event.respond("Danh sách trống. Vui lòng gửi mỗi link/username group trên 1 dòng.")
            return

        u["groups"] = lines
        u["state"] = None
        save_data(data)

        await event.respond(
            f"Đã lưu **{len(lines)}** group:\n" + "\n".join(f"• {g}" for g in lines) +
            "\n\nBây giờ bạn có thể **chuyển tiếp (forward)** tin nhắn cho bot và **reply** bằng `/rai` để rải."
        )
        return


async def main():
    http_runner = await start_http_server()
    await bot.start(bot_token=BOT_TOKEN)
    bot_health["status"] = "alive"

    mt_task = asyncio.create_task(mtproto_keepalive_loop())
    http_ping_task = asyncio.create_task(external_http_ping_loop())

    try:
        await bot.run_until_disconnected()
    finally:
        mt_task.cancel()
        http_ping_task.cancel()
        await asyncio.gather(mt_task, http_ping_task, return_exceptions=True)
        await http_runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main())