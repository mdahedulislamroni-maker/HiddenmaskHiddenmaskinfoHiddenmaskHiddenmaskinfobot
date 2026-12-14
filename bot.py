BOT_TOKEN = "9132962885:AAGiZq0W055KCN0E-61-KNVFHgrbIwyPIw4"
ALLOWED_CHAT_ID = "6217804418"

import asyncio
import ipaddress
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
import httpx
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.error import BadRequest
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, ContextTypes, MessageHandler, filters

IPAPI_KEY = os.getenv("IPAPI_KEY", "")          # Optional: https://ipapi.is
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "")  # Optional: https://www.abuseipdb.com

IPV4_REGEX = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
IPV6_REGEX = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b")


def get_allowed_chat_id() -> int | None:
    if ALLOWED_CHAT_ID is None or str(ALLOWED_CHAT_ID).strip() in ("", "0"):
        return None
    try:
        return int(str(ALLOWED_CHAT_ID).strip())
    except ValueError:
        return None


ALLOWED_ID_INT = get_allowed_chat_id()


def is_authorized(update: Update) -> bool:
    if ALLOWED_ID_INT is None:
        return True
    chat = update.effective_chat
    return bool(chat and chat.id == ALLOWED_ID_INT)


def extract_ip_only(text: str) -> str | None:
    cleaned = text.strip()
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        pass

    for m in IPV4_REGEX.findall(cleaned):
        try:
            return str(ipaddress.ip_address(m))
        except ValueError:
            continue

    for m in IPV6_REGEX.findall(cleaned):
        try:
            return str(ipaddress.ip_address(m))
        except ValueError:
            continue

    return None


def classify_ip(ip_str: str) -> tuple[bool, str, str]:
    ip_obj = ipaddress.ip_address(ip_str)
    ver = f"IPv{ip_obj.version}"
    if ip_obj.is_private:
        return True, ver, "Private / LAN"
    if ip_obj.is_loopback:
        return True, ver, "Loopback"
    if ip_obj.is_link_local:
        return True, ver, "Link-Local"
    if ip_obj.is_multicast:
        return True, ver, "Multicast"
    if ip_obj.is_reserved or ip_obj.is_unspecified:
        return True, ver, "Bogon / Reserved"
    return False, ver, "Public Routable"


def subnet_details(prefix_str: str, ip_str: str) -> tuple[str, str]:
    try:
        net = ipaddress.ip_network(prefix_str, strict=False)
        if isinstance(net, ipaddress.IPv4Network):
            return f"/{net.prefixlen} (Mask: {net.netmask})", f"{net.num_addresses:,} IPs"
        if isinstance(net, ipaddress.IPv6Network):
            return f"/{net.prefixlen}", f"2^{128 - net.prefixlen} addresses"
    except Exception:
        pass

    ip_obj = ipaddress.ip_address(ip_str)
    return ("/32 (Single IP)" if ip_obj.version == 4 else "/128 (Single IP)"), "1 IP"


async def reverse_dns(ip: str) -> str:
    loop = asyncio.get_running_loop()
    try:
        host, _, _ = await loop.run_in_executor(None, socket.gethostbyaddr, ip)
        return host
    except Exception:
        return "None (No PTR)"


def flag_icon(val: bool | None) -> str:
    if val is True:
        return "🔴 Yes"
    if val is False:
        return "🟢 No"
    return "⚪ N/A"


def esc(val: Any) -> str:
    if val is None or val == "":
        return "N/A"
    s = str(val)
    for ch in ("`", "*", "_", "["):
        s = s.replace(ch, "")
    return s


def strip_md(text: str) -> str:
    return text.replace("`", "").replace("*", "")


async def safe_edit_text(msg: Any, text: str, reply_markup: InlineKeyboardMarkup | None = None) -> None:
    trimmed = text[:4090]
    try:
        await msg.edit_text(
            trimmed,
            parse_mode="Markdown",
            reply_markup=reply_markup,
            disable_web_page_preview=True,
        )
    except BadRequest:
        await msg.edit_text(
            strip_md(trimmed),
            reply_markup=reply_markup,
            disable_web_page_preview=True,
        )


async def fetch_ipwho(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    try:
        r = await client.get(f"https://ipwho.is/{ip}")
        if r.status_code == 200:
            data = r.json()
            if data.get("success") is not False:
                return data
    except Exception:
        pass
    return {}


async def fetch_ipapi_is(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    url = f"https://api.ipapi.is/?q={ip}" + (f"&key={IPAPI_KEY}" if IPAPI_KEY else "")
    try:
        r = await client.get(url)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {}


async def fetch_bgpview(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    try:
        r = await client.get(f"https://api.bgpview.io/ip/{ip}")
        if r.status_code == 200:
            return r.json().get("data") or {}
    except Exception:
        pass
    return {}


async def fetch_asn_upstreams(client: httpx.AsyncClient, asn: int | str) -> list[str]:
    asn_digits = str(asn).replace("AS", "").strip()
    if not asn_digits.isdigit():
        return []
    try:
        r = await client.get(f"https://api.bgpview.io/asn/{asn_digits}/upstreams")
        if r.status_code == 200:
            ups = (r.json().get("data") or {}).get("ipv4_upstreams") or []
            result = []
            for u in ups[:4]:
                u_asn = u.get("asn")
                u_name = u.get("name") or u.get("description") or ""
                if u_asn:
                    result.append(f"AS{u_asn} ({esc(u_name)})" if u_name else f"AS{u_asn}")
            return result
    except Exception:
        pass
    return []


async def fetch_shodan_internetdb(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    try:
        r = await client.get(f"https://internetdb.shodan.io/{ip}")
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {}


async def fetch_abuseipdb(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    if not ABUSEIPDB_KEY:
        return {}
    try:
        r = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
        )
        if r.status_code == 200:
            return r.json().get("data") or {}
    except Exception:
        pass
    return {}


async def fetch_rdap(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    try:
        r = await client.get(f"https://rdap.org/ip/{ip}", follow_redirects=True)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {}


def parse_rdap_deep(rdap: dict[str, Any]) -> dict[str, Any]:
    info: dict[str, Any] = {
        "handle": rdap.get("handle") or "N/A",
        "name": rdap.get("name") or "N/A",
        "start": rdap.get("startAddress") or "",
        "end": rdap.get("endAddress") or "",
        "rir": "N/A",
        "abuse_name": "N/A",
        "abuse_email": "N/A",
        "abuse_phone": "N/A",
        "abuse_address": "N/A",
    }

    for link in rdap.get("links") or []:
        href = str(link.get("href", "")).lower()
        for rir_name in ["apnic", "arin", "ripe", "lacnic", "afrinic"]:
            if rir_name in href:
                info["rir"] = rir_name.upper()
                break

    def walk_entities(entities: list[dict[str, Any]]) -> None:
        for ent in entities or []:
            roles = ent.get("roles") or []
            vcard = (ent.get("vcardArray") or [None, []])[1]
            emails, phones, addresses, fns = [], [], [], []
            for item in vcard:
                if not isinstance(item, list) or len(item) < 4:
                    continue
                prop, val = item[0], item[3]
                if prop == "fn" and isinstance(val, str):
                    fns.append(val)
                elif prop == "email" and isinstance(val, str):
                    emails.append(val)
                elif prop == "tel":
                    if isinstance(val, str):
                        phones.append(val.replace("tel:", ""))
                    elif isinstance(val, dict) and val.get("uri"):
                        phones.append(str(val["uri"]).replace("tel:", ""))
                elif prop == "adr" and isinstance(val, list):
                    parts = [str(p).strip() for p in val if isinstance(p, str) and p.strip()]
                    if parts:
                        addresses.append(", ".join(parts))

            if any(r in roles for r in ["abuse", "administrative", "technical", "registrant"]):
                if fns and info["abuse_name"] == "N/A":
                    info["abuse_name"] = fns[0]
                if emails and info["abuse_email"] == "N/A":
                    info["abuse_email"] = emails[0]
                if phones and info["abuse_phone"] == "N/A":
                    info["abuse_phone"] = phones[0]
                if addresses and info["abuse_address"] == "N/A":
                    info["abuse_address"] = addresses[0]

            if ent.get("entities"):
                walk_entities(ent["entities"])

    walk_entities(rdap.get("entities") or [])
    return info


async def build_deep_ip_report(ip: str) -> tuple[str, InlineKeyboardMarkup | None]:
    is_special, ip_ver, ip_class = classify_ip(ip)
    if is_special:
        text = (
            "IP REPORT HIDDEN MASK 🌐\n"
            "━━━━━━━━━━━━━━━━━━━\n"
            f"🎯 IP: `{ip}`\n"
            f"🔢 Protocol: {ip_ver}\n"
            f"🏷️ Class: {ip_class}\n"
            "⚠️ Status: 🟡 Bogon / Non-Routable IP\n"
            "━━━━━━━━━━━━━━━━━━━\n"
            "Ei IP public internet-e routed noy, tai external Geo/ASN/Abuse lookup applicable noy."
        )
        return text, None

    async with httpx.AsyncClient(timeout=12) as client:
        ipwho, ipapi, bgp, shodan, abuse_db, rdap, ptr = await asyncio.gather(
            fetch_ipwho(client, ip),
            fetch_ipapi_is(client, ip),
            fetch_bgpview(client, ip),
            fetch_shodan_internetdb(client, ip),
            fetch_abuseipdb(client, ip),
            fetch_rdap(client, ip),
            reverse_dns(ip),
        )

        rdap_info = parse_rdap_deep(rdap)
        asn_data = ipapi.get("asn") or {}
        conn_data = ipwho.get("connection") or {}
        bgp_prefixes = bgp.get("prefixes") or []
        bgp_asn = (bgp_prefixes[0].get("asn") or {}) if bgp_prefixes else {}

        asn_num = asn_data.get("asn") or bgp_asn.get("asn") or conn_data.get("asn") or "N/A"
        upstreams = await fetch_asn_upstreams(client, asn_num)

    asn_org = asn_data.get("org") or bgp_asn.get("description") or conn_data.get("org") or rdap_info["name"]
    isp = asn_data.get("descr") or conn_data.get("isp") or asn_org
    route_block = (
        asn_data.get("route")
        or (bgp_prefixes[0].get("prefix") if bgp_prefixes else None)
        or (f"{rdap_info['start']} - {rdap_info['end']}" if rdap_info["start"] and rdap_info["end"] else "N/A")
    )
    mask_str, block_size_str = subnet_details(route_block, ip)
    domain = (ipapi.get("company") or {}).get("domain") or conn_data.get("domain") or "null"
    net_type = (asn_data.get("type") or abuse_db.get("usageType") or "ISP").upper()
    rir = bgp.get("rir_allocation", {}).get("rir_name") or rdap_info["rir"]

    loc_ipapi = ipapi.get("location") or {}
    country = loc_ipapi.get("country") or ipwho.get("country") or "N/A"
    country_code = loc_ipapi.get("country_code") or ipwho.get("country_code") or ""
    city = loc_ipapi.get("city") or ipwho.get("city") or "N/A"
    region = loc_ipapi.get("state") or ipwho.get("region") or "N/A"
    continent = ipwho.get("continent") or "N/A"
    postal = loc_ipapi.get("zip") or ipwho.get("postal") or "N/A"
    lat = loc_ipapi.get("latitude") if loc_ipapi.get("latitude") is not None else ipwho.get("latitude")
    lon = loc_ipapi.get("longitude") if loc_ipapi.get("longitude") is not None else ipwho.get("longitude")

    tz_data = ipwho.get("timezone") or {}
    timezone = tz_data.get("id") or loc_ipapi.get("timezone") or "N/A"
    utc_offset = tz_data.get("utc") or ""
    currency = (ipwho.get("currency") or {}).get("code") or loc_ipapi.get("currency_code") or "N/A"
    calling_code = ipwho.get("calling_code") or loc_ipapi.get("calling_code") or "N/A"
    is_anycast = bool(asn_data.get("anycast")) if "anycast" in asn_data else False
    is_satellite = any(k in str(isp).lower() for k in ["starlink", "satellite", "viasat", "hughesnet"])
    is_eu = bool(ipwho.get("is_eu")) if "is_eu" in ipwho else False

    is_vpn = ipapi.get("is_vpn")
    is_proxy = ipapi.get("is_proxy")
    is_tor = ipapi.get("is_tor") or abuse_db.get("isTor")
    is_hosting = ipapi.get("is_datacenter")
    is_abuser = ipapi.get("is_abuser")
    is_icloud_relay = ipapi.get("is_icloud_relay")
    is_mobile = ipapi.get("is_mobile")
    is_crawler = ipapi.get("is_crawler")
    is_anonymous = any(x is True for x in [is_vpn, is_proxy, is_tor, is_hosting, is_icloud_relay])

    abuse_score = abuse_db.get("abuseConfidenceScore")
    total_reports = abuse_db.get("totalReports")
    open_ports = shodan.get("ports") or []
    vulns = shodan.get("vulns") or []

    if (abuse_score is not None and abuse_score >= 50) or is_tor or is_abuser:
        status_badge = f"🔴 High Risk ({abuse_score}% Abuse)" if abuse_score is not None else "🔴 High Risk Network"
    elif any(x is True for x in [is_vpn, is_proxy, is_hosting]) or (abuse_score is not None and abuse_score >= 15):
        status_badge = "🟡 Caution / Masked or Datacenter"
    else:
        status_badge = f"🟢 Safe Network ({abuse_score}% Abuse)" if abuse_score is not None else "🟢 Safe Network"

    abuse_data = ipapi.get("abuse") or {}
    abuse_name = abuse_data.get("name") or rdap_info["abuse_name"] or rdap_info["name"]
    abuse_email = abuse_data.get("email") or rdap_info["abuse_email"]
    abuse_phone = abuse_data.get("phone") or rdap_info["abuse_phone"]
    abuse_address = abuse_data.get("address") or rdap_info["abuse_address"]
    abuse_net = f"{rdap_info['start']} - {rdap_info['end']}" if rdap_info["start"] and rdap_info["end"] else route_block

    country_display = f"{esc(country)} ({esc(country_code)})" if country_code else esc(country)
    asn_display = f"AS{asn_num} {esc(asn_org)}" if str(asn_num).isdigit() else f"{esc(asn_num)} {esc(asn_org)}"
    tz_display = f"{esc(timezone)} ({esc(utc_offset)})" if utc_offset else esc(timezone)
    ports_display = ", ".join(str(p) for p in open_ports[:15]) if open_ports else "None Detected"
    cves_display = f"{len(vulns)} CVEs ({esc(', '.join(vulns[:4]))}...)" if len(vulns) > 4 else (esc(", ".join(vulns)) if vulns else "None")
    upstreams_display = " -> ".join(upstreams) if upstreams else "N/A"

    report = (
        "IP REPORT HIDDEN MASK 🌐\n"
        "━━━━━━━━━━━━━━━━━━━\n"
        f"🎯 IP: `{ip}`\n"
        f"🏢 ISP: {esc(isp)}\n"
        f"⚠️ Status: {status_badge}\n"
        "━━━━━━━━━━━━━━━━━━━\n\n"
        "📍 LOCATION MAPPING\n"
        f"• Country: {country_display}\n"
        f"• City: {esc(city)}\n"
        f"• Region: {esc(region)}\n"
        f"• Continent: {esc(continent)}\n"
        f"• Postal Code: {esc(postal)}\n"
        + (f"• GPS: `{lat}, {lon}`\n" if lat is not None and lon is not None else "")
        + "\n📡 NETWORK & BGP / ASN\n"
        f"• ASN: {asn_display}\n"
        f"• Organization: {esc(asn_org)}\n"
        f"• Route Block: `{esc(route_block)}`\n"
        f"• Prefix / Mask: `{esc(mask_str)}`\n"
        f"• Block Capacity: {esc(block_size_str)}\n"
        f"• Reverse DNS: `{esc(ptr)}`\n"
        f"• Domain: {esc(domain)}\n"
        f"• Type / RIR: {esc(net_type)} | {esc(rir)}\n"
        f"• BGP Upstreams: {upstreams_display}\n\n"
        "⚙️ SYSTEM & TECHNICAL\n"
        f"• IP Version: {ip_ver} ({ip_class})\n"
        f"• Time Zone: {tz_display}\n"
        f"• Currency: {esc(currency)}\n"
        f"• Calling Code: +{str(calling_code).lstrip('+')}\n"
        f"• Anycast: {'Yes' if is_anycast else 'No'}\n"
        f"• Satellite: {'Yes' if is_satellite else 'No'}\n"
        f"• Mobile Carrier: {flag_icon(is_mobile)}\n"
        f"• EU Member: {'Yes' if is_eu else 'No'}\n\n"
        "🔒 PRIVACY & SECURITY\n"
        f"• VPN/Proxy: {flag_icon(bool(is_vpn or is_proxy) if (is_vpn is not None or is_proxy is not None) else None)}\n"
        f"• Tor Node: {flag_icon(is_tor)}\n"
        f"• Hosting/DC: {flag_icon(is_hosting)}\n"
        f"• Bogon IP: 🟢 No\n"
        f"• Spammer/Abuser: {flag_icon(is_abuser)}\n"
        f"• iCloud Relay: {flag_icon(is_icloud_relay)}\n"
        f"• Search Crawler: {flag_icon(is_crawler)}\n"
        f"• Anonymous: {flag_icon(is_anonymous if any(x is not None for x in [is_vpn, is_proxy, is_tor, is_hosting, is_icloud_relay]) else None)}\n\n"
        "🛡️ REPUTATION & EXPOSURE\n"
        f"• Open Ports: `{ports_display}`\n"
        f"• Known CVEs: `{esc(cves_display)}`\n"
        + (
            f"• Abuse Score: `{abuse_score}%` ({total_reports} reports)\n"
            if abuse_score is not None
            else "• Abuse Score: Optional API key not set\n"
        )
        + "\n🚨 ABUSE & RDAP CONTACT\n"
        f"• Name: {esc(abuse_name)}\n"
        f"• Email: {esc(abuse_email)}\n"
        f"• Phone: {esc(abuse_phone)}\n"
        f"• Address: {esc(abuse_address)}\n"
        f"• Network: `{esc(abuse_net)}`\n"
        f"• RDAP Handle: `{esc(rdap_info['handle'])}`\n"
        "━━━━━━━━━━━━━━━━━━━"
    )

    buttons: list[list[InlineKeyboardButton]] = []
    row1: list[InlineKeyboardButton] = []
    if lat is not None and lon is not None:
        row1.append(InlineKeyboardButton("🧭 Google Maps", url=f"https://www.google.com/maps?q={lat},{lon}"))
    row1.append(InlineKeyboardButton("🛡️ Ports & CVEs", callback_data=f"shodan:{ip}"))
    buttons.append(row1)
    buttons.append([InlineKeyboardButton("🔄 Re-Scan", callback_data=f"rescan:{ip}")])

    return report, InlineKeyboardMarkup(buttons)


async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_authorized(update) or not update.message:
        return
    await update.message.reply_text(
        "🌐 *IP Intelligence Bot Ready*\n\nKhali IP pathan (example: `103.181.72.7`).",
        parse_mode="Markdown",
    )


async def handle_ip_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_authorized(update) or not update.message or not update.message.text:
        return

    ip = extract_ip_only(update.message.text)
    if not ip:
        await update.message.reply_text("🎯 Khali ekta valid *IP* pathan.", parse_mode="Markdown")
        return

    status_msg = await update.message.reply_text(f"🔍 Deep scanning `{ip}`...", parse_mode="Markdown")
    report, keyboard = await build_deep_ip_report(ip)
    await safe_edit_text(status_msg, report, reply_markup=keyboard)


async def button_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_authorized(update):
        return
    query = update.callback_query
    if not query or not query.data:
        return
    await query.answer()

    action, _, ip = query.data.partition(":")
    if action == "rescan":
        report, keyboard = await build_deep_ip_report(ip)
        await safe_edit_text(query.message, report, reply_markup=keyboard)
    elif action == "shodan":
        async with httpx.AsyncClient(timeout=10) as client:
            data = await fetch_shodan_internetdb(client, ip)
        if not data:
            await query.message.reply_text(f"🛡️ `{ip}` er jonno kono open ports ba CVEs pawa jayni.", parse_mode="Markdown")
            return
        ports = ", ".join(str(p) for p in data.get("ports", [])) or "None"
        vulns = ", ".join(data.get("vulns", [])) or "None"
        hosts = ", ".join(data.get("hostnames", [])) or "None"
        tags = ", ".join(data.get("tags", [])) or "None"
        detail = (
            f"🛡️ *SHODAN SURFACE REPORT* (`{ip}`)\n"
            "━━━━━━━━━━━━━━━━━━━\n"
            f"• *Open Ports:* `{ports}`\n"
            f"• *Hostnames:* `{esc(hosts)}`\n"
            f"• *Tags:* `{esc(tags)}`\n"
            f"• *CVEs:* `{esc(vulns)}`"
        )
        await query.message.reply_text(detail, parse_mode="Markdown")


def start_health_server() -> None:
    port = int(os.getenv("PORT", "10000"))

    class HealthHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK")

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("0.0.0.0", port), HealthHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def main() -> None:
    if not BOT_TOKEN or BOT_TOKEN == "9132962885:AAGiZq0W055KCN0E-61-KNVFHgrbIwyPIw4":
        raise RuntimeError("9132962885:AAGiZq0W055KCN0E-61-KNVFHgrbIwyPIw4!")

    start_health_server()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start_cmd))
    app.add_handler(CallbackQueryHandler(button_callback))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_ip_message))
    print("IP Intelligence Bot running on Render...")
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
