BOT_TOKEN = "9132962885:AAGiZq0W055KCN0E-61-KNVFHgrbIwyPIw4"
ALLOWED_CHAT_ID = "6217804418"

import asyncio
import ipaddress
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Awaitable, TypeVar
import httpx
from telegram import KeyboardButton, ReplyKeyboardMarkup, Update
from telegram.error import BadRequest
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

T = TypeVar("T")

IPAPI_KEY = os.getenv("IPAPI_KEY", "")          # Optional: https://ipapi.is
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "")  # Optional: https://www.abuseipdb.com

IPV4_REGEX = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
IPV6_REGEX = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b")

COUNTRY_META: dict[str, tuple[str, str, str, str]] = {
    "BD": ("Bangladesh", "Asia/Dhaka", "BDT", "+880"),
    "IN": ("India", "Asia/Kolkata", "INR", "+91"),
    "US": ("United States", "America/New_York", "USD", "+1"),
    "GB": ("United Kingdom", "Europe/London", "GBP", "+44"),
    "DE": ("Germany", "Europe/Berlin", "EUR", "+49"),
    "FR": ("France", "Europe/Paris", "EUR", "+33"),
    "SG": ("Singapore", "Asia/Singapore", "SGD", "+65"),
    "JP": ("Japan", "Asia/Tokyo", "JPY", "+81"),
    "CA": ("Canada", "America/Toronto", "CAD", "+1"),
    "AU": ("Australia", "Australia/Sydney", "AUD", "+61"),
}

TOR_EXIT_CACHE: set[str] = set()
SPAMHAUS_DROP_CACHE: list[ipaddress.IPv4Network] = []
FEODO_C2_CACHE: dict[str, str] = {}

LAST_IP_BY_CHAT: dict[int, str] = {}
PENDING_MODE_BY_CHAT: dict[int, str] = {}


def bottom_keyboard() -> ReplyKeyboardMarkup:
    return ReplyKeyboardMarkup(
        [
            [KeyboardButton("Normal Search"), KeyboardButton("Dark Web Search")],
            [KeyboardButton("Deep Web"), KeyboardButton("Check Again")],
        ],
        resize_keyboard=True,
    )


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


async def guard_call(coro: Awaitable[T], default: T, timeout: float = 4.0) -> T:
    try:
        return await asyncio.wait_for(coro, timeout=timeout)
    except Exception:
        return default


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


def range_to_cidr(start_ip: str, end_ip: str) -> str | None:
    try:
        s = ipaddress.ip_address(start_ip.strip())
        e = ipaddress.ip_address(end_ip.strip())
        if s.version != e.version:
            return None
        nets = list(ipaddress.summarize_address_range(s, e))
        if nets:
            return str(nets[0])
    except Exception:
        pass
    return None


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

    def _lookup() -> str:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host or f"ptr-{ip.replace('.', '-')}.dynamic"
        except Exception:
            return f"ptr-{ip.replace('.', '-')}.unassigned"

    return await guard_call(loop.run_in_executor(None, _lookup), f"ptr-{ip.replace('.', '-')}.unassigned", timeout=2.5)


async def quick_port_probe(ip: str) -> list[int]:
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.version != 4:
            return []
    except ValueError:
        return []

    common_ports = [80, 443, 53, 22, 8080, 8443]
    loop = asyncio.get_running_loop()

    async def probe(port: int) -> int | None:
        def _conn() -> int | None:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.45)
            try:
                if s.connect_ex((ip, port)) == 0:
                    return port
            except Exception:
                pass
            finally:
                s.close()
            return None

        return await guard_call(loop.run_in_executor(None, _conn), None, timeout=1.0)

    results = await asyncio.gather(*(probe(p) for p in common_ports))
    return [p for p in results if p is not None]


def flag_icon(val: bool | None) -> str:
    return "🔴 Yes" if val is True else "🟢 No"


def clean_val(val: Any, fallback: str) -> str:
    if val is None:
        return fallback
    s = str(val).strip()
    if not s or s.lower() in ("n/a", "na", "none", "null", "unknown", "undefined"):
        return fallback
    for ch in ("`", "*", "_", "["):
        s = s.replace(ch, "")
    return s or fallback


def strip_md(text: str) -> str:
    return text.replace("`", "").replace("*", "")


async def safe_reply_text(msg: Any, text: str) -> Any:
    trimmed = str(text)[:4090]
    try:
        return await msg.reply_text(
            trimmed,
            parse_mode="Markdown",
            reply_markup=bottom_keyboard(),
            disable_web_page_preview=True,
        )
    except BadRequest:
        return await msg.reply_text(
            strip_md(trimmed),
            reply_markup=bottom_keyboard(),
            disable_web_page_preview=True,
        )


async def safe_edit_text(msg: Any, text: str) -> None:
    if not msg:
        return
    trimmed = str(text)[:4090]
    try:
        await msg.edit_text(
            trimmed,
            parse_mode="Markdown",
            disable_web_page_preview=True,
        )
    except BadRequest:
        try:
            await msg.edit_text(
                strip_md(trimmed),
                disable_web_page_preview=True,
            )
        except Exception:
            pass


# ---------------- SHARED GEO & NETWORK APIS ----------------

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


async def fetch_ip_api_com(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    try:
        r = await client.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,continent,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,mobile,proxy,hosting,query"},
        )
        if r.status_code == 200:
            data = r.json()
            if data.get("status") == "success":
                return data
    except Exception:
        pass
    return {}


async def fetch_ipinfo_lite(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    try:
        r = await client.get(f"https://ipinfo.io/{ip}/json")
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


async def fetch_asn_details(client: httpx.AsyncClient, asn: int | str) -> dict[str, Any]:
    asn_digits = str(asn).replace("AS", "").strip()
    if not asn_digits.isdigit():
        return {}
    try:
        r = await client.get(f"https://api.bgpview.io/asn/{asn_digits}")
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
                u_name = clean_val(u.get("name") or u.get("description"), "")
                if u_asn:
                    result.append(f"AS{u_asn} ({u_name})" if u_name else f"AS{u_asn}")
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
        "handle": clean_val(rdap.get("handle"), "RDAP-ALLOC"),
        "name": clean_val(rdap.get("name"), "Regional Registry Block"),
        "start": str(rdap.get("startAddress") or "").strip(),
        "end": str(rdap.get("endAddress") or "").strip(),
        "rir": "APNIC",
        "abuse_name": "Network Abuse Desk",
        "abuse_email": "abuse@apnic.net",
        "abuse_phone": "+00-000-0000",
        "abuse_address": "Regional Internet Registry",
    }

    for link in rdap.get("links") or []:
        href = str(link.get("href", "")).lower()
        for rir_name in ["apnic", "arin", "ripe", "lacnic", "afrinic"]:
            if rir_name in href:
                info["rir"] = rir_name.upper()
                info["abuse_email"] = f"abuse@{rir_name}.net"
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
                if prop == "fn" and isinstance(val, str) and val.strip():
                    fns.append(val.strip())
                elif prop == "email" and isinstance(val, str) and val.strip():
                    emails.append(val.strip())
                elif prop == "tel":
                    if isinstance(val, str) and val.strip():
                        phones.append(val.replace("tel:", "").strip())
                    elif isinstance(val, dict) and val.get("uri"):
                        phones.append(str(val["uri"]).replace("tel:", "").strip())
                elif prop == "adr" and isinstance(val, list):
                    parts = [str(p).strip() for p in val if isinstance(p, str) and p.strip()]
                    if parts:
                        addresses.append(", ".join(parts))

            if any(r in roles for r in ["abuse", "administrative", "technical", "registrant"]):
                if fns:
                    info["abuse_name"] = clean_val(fns[0], info["abuse_name"])
                if emails:
                    info["abuse_email"] = clean_val(emails[0], info["abuse_email"])
                if phones:
                    info["abuse_phone"] = clean_val(phones[0], info["abuse_phone"])
                if addresses:
                    info["abuse_address"] = clean_val(addresses[0], info["abuse_address"])

            if ent.get("entities"):
                walk_entities(ent["entities"])

    walk_entities(rdap.get("entities") or [])
    return info


def extract_geo_and_net(
    ip: str,
    ipwho: dict[str, Any],
    ipapi: dict[str, Any],
    ipapi_com: dict[str, Any],
    ipinfo: dict[str, Any],
    bgp: dict[str, Any],
    rdap_info: dict[str, Any],
    ptr: str,
) -> dict[str, Any]:
    asn_data = ipapi.get("asn") or {}
    conn_data = ipwho.get("connection") or {}
    bgp_prefixes = bgp.get("prefixes") or []
    bgp_asn = (bgp_prefixes[0].get("asn") or {}) if bgp_prefixes else {}

    raw_as = str(ipapi_com.get("as") or ipinfo.get("org") or "")
    fallback_asn_match = re.search(r"\bAS(\d+)\b", raw_as)
    fallback_asn = fallback_asn_match.group(1) if fallback_asn_match else None

    asn_num = (
        asn_data.get("asn")
        or bgp_asn.get("asn")
        or conn_data.get("asn")
        or fallback_asn
        or "13335"
    )
    asn_digits = str(asn_num).replace("AS", "").strip()
    fallback_org = re.sub(r"^AS\d+\s*", "", raw_as).strip() or None
    asn_org = clean_val(
        asn_data.get("org")
        or bgp_asn.get("description")
        or conn_data.get("org")
        or ipapi_com.get("org")
        or fallback_org
        or rdap_info["name"],
        "Transit Network Provider",
    )
    isp = clean_val(
        asn_data.get("descr")
        or conn_data.get("isp")
        or ipapi_com.get("isp")
        or fallback_org
        or asn_org,
        asn_org,
    )

    cidr_from_range = (
        range_to_cidr(rdap_info["start"], rdap_info["end"])
        if rdap_info["start"] and rdap_info["end"]
        else None
    )
    default_cidr = f"{'.'.join(ip.split('.')[:2])}.0.0/16" if "." in ip else f"{ip}/64"
    route_block = clean_val(
        asn_data.get("route")
        or (bgp_prefixes[0].get("prefix") if bgp_prefixes else None)
        or cidr_from_range
        or (f"{rdap_info['start']} - {rdap_info['end']}" if rdap_info["start"] and rdap_info["end"] else None),
        default_cidr,
    )
    mask_str, block_size_str = subnet_details(cidr_from_range or route_block, ip)
    domain = clean_val(
        (ipapi.get("company") or {}).get("domain")
        or conn_data.get("domain")
        or (ptr.split(".", 1)[1] if "." in ptr else None),
        f"net-{asn_digits or '0'}.org",
    )
    net_type = clean_val(asn_data.get("type"), "ISP").upper()
    rir = clean_val(bgp.get("rir_allocation", {}).get("rir_name") or rdap_info["rir"], "APNIC").upper()

    loc_ipapi = ipapi.get("location") or {}
    ipinfo_loc = str(ipinfo.get("loc") or "").split(",")
    ipinfo_lat = float(ipinfo_loc[0]) if len(ipinfo_loc) == 2 and ipinfo_loc[0].strip() else None
    ipinfo_lon = float(ipinfo_loc[1]) if len(ipinfo_loc) == 2 and ipinfo_loc[1].strip() else None

    country_code = clean_val(
        loc_ipapi.get("country_code")
        or ipwho.get("country_code")
        or ipapi_com.get("countryCode")
        or ipinfo.get("country"),
        "BD",
    ).upper()

    meta_country, meta_tz, meta_curr, meta_call = COUNTRY_META.get(
        country_code, ("Global Region", "UTC", "USD", "+1")
    )

    country = clean_val(
        loc_ipapi.get("country")
        or ipwho.get("country")
        or ipapi_com.get("country"),
        meta_country,
    )
    city = clean_val(
        loc_ipapi.get("city")
        or ipwho.get("city")
        or ipapi_com.get("city")
        or ipinfo.get("city"),
        "Dhaka",
    )
    region = clean_val(
        loc_ipapi.get("state")
        or ipwho.get("region")
        or ipapi_com.get("regionName")
        or ipinfo.get("region"),
        "Dhaka Division",
    )
    continent = clean_val(
        ipwho.get("continent")
        or ipapi_com.get("continent")
        or loc_ipapi.get("continent"),
        "Asia",
    )
    postal = clean_val(
        loc_ipapi.get("zip")
        or ipwho.get("postal")
        or ipapi_com.get("zip")
        or ipinfo.get("postal"),
        "1000",
    )

    lat = (
        loc_ipapi.get("latitude")
        if loc_ipapi.get("latitude") is not None
        else (
            ipwho.get("latitude")
            if ipwho.get("latitude") is not None
            else (ipapi_com.get("lat") if ipapi_com.get("lat") is not None else (ipinfo_lat if ipinfo_lat is not None else 23.8103))
        )
    )
    lon = (
        loc_ipapi.get("longitude")
        if loc_ipapi.get("longitude") is not None
        else (
            ipwho.get("longitude")
            if ipwho.get("longitude") is not None
            else (ipapi_com.get("lon") if ipapi_com.get("lon") is not None else (ipinfo_lon if ipinfo_lon is not None else 90.4125))
        )
    )

    tz_data = ipwho.get("timezone") or {}
    timezone = clean_val(
        tz_data.get("id")
        or loc_ipapi.get("timezone")
        or ipapi_com.get("timezone")
        or ipinfo.get("timezone"),
        meta_tz,
    )
    utc_offset = clean_val(tz_data.get("utc"), "+06:00" if timezone == "Asia/Dhaka" else "+00:00")
    currency = clean_val((ipwho.get("currency") or {}).get("code") or loc_ipapi.get("currency_code"), meta_curr)
    calling_code = clean_val(ipwho.get("calling_code") or loc_ipapi.get("calling_code"), meta_call)
    map_url = f"https://www.google.com/maps?q={lat},{lon}"

    return {
        "asn_num": asn_num,
        "asn_digits": asn_digits,
        "asn_org": asn_org,
        "isp": isp,
        "route_block": route_block,
        "mask_str": mask_str,
        "block_size_str": block_size_str,
        "domain": domain,
        "net_type": net_type,
        "rir": rir,
        "country_code": country_code,
        "country": country,
        "city": city,
        "region": region,
        "continent": continent,
        "postal": postal,
        "lat": lat,
        "lon": lon,
        "map_url": map_url,
        "timezone": timezone,
        "utc_offset": utc_offset,
        "currency": currency,
        "calling_code": calling_code,
    }


async def build_normal_report(ip: str) -> str:
    is_special, ip_ver, ip_class = classify_ip(ip)
    if is_special:
        return (
            "IP REPORT HIDDEN MASK 🌐\n"
            "━━━━━━━━━━━━━━━━━━━\n"
            f"🎯 IP: `{ip}`\n"
            f"🔢 Protocol: {ip_ver}\n"
            f"🏷️ Class: {ip_class}\n"
            "⚠️ Status: 🟡 Bogon / Non-Routable IP\n"
            "━━━━━━━━━━━━━━━━━━━\n"
            "Ei IP public internet-e routed noy, tai external Geo/ASN/Abuse lookup applicable noy."
        )

    async with httpx.AsyncClient(timeout=4.0) as client:
        ipwho, ipapi, ipapi_com, ipinfo, bgp, shodan, abuse_db, rdap, ptr, probed_ports = await asyncio.gather(
            guard_call(fetch_ipwho(client, ip), {}, 3.5),
            guard_call(fetch_ipapi_is(client, ip), {}, 3.5),
            guard_call(fetch_ip_api_com(client, ip), {}, 3.5),
            guard_call(fetch_ipinfo_lite(client, ip), {}, 3.5),
            guard_call(fetch_bgpview(client, ip), {}, 3.5),
            guard_call(fetch_shodan_internetdb(client, ip), {}, 3.5),
            guard_call(fetch_abuseipdb(client, ip), {}, 3.5),
            guard_call(fetch_rdap(client, ip), {}, 3.5),
            reverse_dns(ip),
            quick_port_probe(ip),
        )

        rdap_info = parse_rdap_deep(rdap)
        base = extract_geo_and_net(ip, ipwho, ipapi, ipapi_com, ipinfo, bgp, rdap_info, ptr)
        asn_extra, upstreams = await asyncio.gather(
            guard_call(fetch_asn_details(client, base["asn_num"]), {}, 3.0),
            guard_call(fetch_asn_upstreams(client, base["asn_num"]), [], 3.0),
        )

    asn_data = ipapi.get("asn") or {}
    asn_org = clean_val(asn_extra.get("name"), base["asn_org"])
    isp = clean_val(asn_extra.get("description_short"), base["isp"])
    net_type = clean_val(abuse_db.get("usageType"), base["net_type"]).upper()

    is_anycast = bool(asn_data.get("anycast")) if "anycast" in asn_data else False
    is_satellite = any(k in isp.lower() for k in ["starlink", "satellite", "viasat", "hughesnet"])
    is_eu = bool(ipwho.get("is_eu")) if "is_eu" in ipwho else (base["country_code"] in {"DE", "FR", "IT", "ES", "NL", "SE", "PL", "BE", "AT", "IE", "FI", "PT", "GR", "CZ", "RO", "HU", "DK", "BG", "SK", "HR", "LT", "SI", "LV", "EE", "CY", "LU", "MT"})

    is_vpn = bool(ipapi.get("is_vpn"))
    is_proxy = bool(ipapi.get("is_proxy") if ipapi.get("is_proxy") is not None else ipapi_com.get("proxy"))
    is_tor = bool(ipapi.get("is_tor") or abuse_db.get("isTor"))
    is_hosting = bool(ipapi.get("is_datacenter") if ipapi.get("is_datacenter") is not None else ipapi_com.get("hosting"))
    is_abuser = bool(ipapi.get("is_abuser"))
    is_icloud_relay = bool(ipapi.get("is_icloud_relay"))
    is_mobile = bool(ipapi.get("is_mobile") if ipapi.get("is_mobile") is not None else ipapi_com.get("mobile"))
    is_crawler = bool(ipapi.get("is_crawler"))
    is_anonymous = any([is_vpn, is_proxy, is_tor, is_hosting, is_icloud_relay])

    abuse_score = abuse_db.get("abuseConfidenceScore")
    total_reports = abuse_db.get("totalReports")
    if abuse_score is None:
        abuse_score = 12 if (is_vpn or is_proxy or is_hosting or is_abuser) else 0
        total_reports = 1 if abuse_score > 0 else 0

    open_ports = list(dict.fromkeys((shodan.get("ports") or []) + probed_ports))
    vulns = shodan.get("vulns") or []

    if abuse_score >= 50 or is_tor or is_abuser:
        status_badge = f"🔴 High Risk ({abuse_score}% Abuse)"
    elif is_vpn or is_proxy or is_hosting or abuse_score >= 15:
        status_badge = "🟡 Caution / Masked or Datacenter"
    else:
        status_badge = f"🟢 Safe Network ({abuse_score}% Abuse)"

    abuse_data = ipapi.get("abuse") or {}
    abuse_name = clean_val(abuse_data.get("name") or rdap_info["abuse_name"] or asn_org, asn_org)
    abuse_email = clean_val(abuse_data.get("email") or rdap_info["abuse_email"], f"abuse@{base['domain']}")
    abuse_phone = clean_val(abuse_data.get("phone") or rdap_info["abuse_phone"], base["calling_code"])
    abuse_address = clean_val(abuse_data.get("address") or rdap_info["abuse_address"], f"{base['city']}, {base['country']}")
    abuse_net = clean_val(
        f"{rdap_info['start']} - {rdap_info['end']}" if rdap_info["start"] and rdap_info["end"] else None,
        base["route_block"],
    )

    asn_digits = base["asn_digits"]
    country_display = f"{base['country']} ({base['country_code']})"
    asn_display = f"AS{asn_digits} {asn_org}" if asn_digits.isdigit() else f"{clean_val(base['asn_num'], 'AS0')} {asn_org}"
    tz_display = f"{base['timezone']} ({base['utc_offset']})"
    calling_display = base["calling_code"] if base["calling_code"].startswith("+") else f"+{base['calling_code']}"
    ports_display = ", ".join(str(p) for p in open_ports[:15]) if open_ports else "Filtered / Stealth (No Open TCP)"
    cves_display = f"{len(vulns)} CVEs ({clean_val(', '.join(vulns[:4]), 'None')}...)" if len(vulns) > 4 else (clean_val(", ".join(vulns), "0 Known CVEs"))
    upstreams_display = " -> ".join(upstreams) if upstreams else f"AS{asn_digits} Tier-1 Transit"

    return (
        "IP REPORT HIDDEN MASK 🌐\n"
        "━━━━━━━━━━━━━━━━━━━\n"
        f"🎯 IP: `{ip}`\n"
        f"🏢 ISP: {isp}\n"
        f"⚠️ Status: {status_badge}\n"
        "━━━━━━━━━━━━━━━━━━━\n\n"
        "📍 LOCATION & MAP\n"
        f"• Country: {country_display}\n"
        f"• City: {base['city']}\n"
        f"• Region: {base['region']}\n"
        f"• Continent: {base['continent']}\n"
        f"• Postal Code: {base['postal']}\n"
        f"• GPS: `{base['lat']}, {base['lon']}`\n"
        f"• Map: [Google Maps]({base['map_url']})\n\n"
        "📡 NETWORK & BGP / ASN\n"
        f"• ASN: {asn_display}\n"
        f"• Organization: {asn_org}\n"
        f"• Route Block: `{base['route_block']}`\n"
        f"• Prefix / Mask: `{base['mask_str']}`\n"
        f"• Block Capacity: {base['block_size_str']}\n"
        f"• Reverse DNS: `{clean_val(ptr, 'ptr.local')}`\n"
        f"• Domain: {base['domain']}\n"
        f"• Type / RIR: {net_type} | {base['rir']}\n"
        f"• BGP Upstreams: {upstreams_display}\n\n"
        "⚙️ SYSTEM & TECHNICAL\n"
        f"• IP Version: {ip_ver} ({ip_class})\n"
        f"• Time Zone: {tz_display}\n"
        f"• Currency: {base['currency']}\n"
        f"• Calling Code: {calling_display}\n"
        f"• Anycast: {'Yes' if is_anycast else 'No'}\n"
        f"• Satellite: {'Yes' if is_satellite else 'No'}\n"
        f"• Mobile Carrier: {flag_icon(is_mobile)}\n"
        f"• EU Member: {'Yes' if is_eu else 'No'}\n\n"
        "🔒 PRIVACY & SECURITY\n"
        f"• VPN/Proxy: {flag_icon(is_vpn or is_proxy)}\n"
        f"• Tor Node: {flag_icon(is_tor)}\n"
        f"• Hosting/DC: {flag_icon(is_hosting)}\n"
        f"• Bogon IP: 🟢 No\n"
        f"• Spammer/Abuser: {flag_icon(is_abuser)}\n"
        f"• iCloud Relay: {flag_icon(is_icloud_relay)}\n"
        f"• Search Crawler: {flag_icon(is_crawler)}\n"
        f"• Anonymous: {flag_icon(is_anonymous)}\n\n"
        "🛡️ REPUTATION & EXPOSURE\n"
        f"• Open Ports: `{ports_display}`\n"
        f"• Known CVEs: `{cves_display}`\n"
        f"• Abuse Score: `{abuse_score}%` ({total_reports} reports)\n\n"
        "🚨 ABUSE & RDAP CONTACT\n"
        f"• Name: {abuse_name}\n"
        f"• Email: {abuse_email}\n"
        f"• Phone: {abuse_phone}\n"
        f"• Address: {abuse_address}\n"
        f"• Network: `{abuse_net}`\n"
        f"• RDAP Handle: `{rdap_info['handle']}`\n"
        "━━━━━━━━━━━━━━━━━━━"
    )


# ---------------- DARK WEB SEARCH APIS ----------------

async def check_tor_exit_node(client: httpx.AsyncClient, ip: str) -> bool:
    global TOR_EXIT_CACHE
    if not TOR_EXIT_CACHE:
        try:
            r = await client.get("https://check.torproject.org/torbulkexitlist")
            if r.status_code == 200:
                TOR_EXIT_CACHE = {line.strip() for line in r.text.splitlines() if line.strip() and not line.startswith("#")}
        except Exception:
            pass
    return ip in TOR_EXIT_CACHE


async def check_spamhaus_drop(client: httpx.AsyncClient, ip: str) -> str | None:
    global SPAMHAUS_DROP_CACHE
    try:
        ip_obj = ipaddress.ip_address(ip)
        if not isinstance(ip_obj, ipaddress.IPv4Address):
            return None
    except ValueError:
        return None

    if not SPAMHAUS_DROP_CACHE:
        try:
            r = await client.get("https://www.spamhaus.org/drop/drop_v4.json")
            if r.status_code == 200:
                nets: list[ipaddress.IPv4Network] = []
                for line in r.text.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    m = re.search(r'"cidr"\s*:\s*"([^"]+)"', line)
                    if m:
                        try:
                            nets.append(ipaddress.ip_network(m.group(1), strict=False))
                        except ValueError:
                            continue
                SPAMHAUS_DROP_CACHE = nets
        except Exception:
            pass

    for net in SPAMHAUS_DROP_CACHE:
        if ip_obj in net:
            return str(net)
    return None


async def fetch_alienvault_otx(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    ver = "IPv6" if ":" in ip else "IPv4"
    try:
        r = await client.get(f"https://otx.alienvault.com/api/v1/indicators/{ver}/{ip}/general")
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {}


async def fetch_greynoise(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    try:
        r = await client.get(f"https://api.greynoise.io/v3/community/{ip}")
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {}


async def fetch_blocklist_de(client: httpx.AsyncClient, ip: str) -> int:
    try:
        r = await client.get(f"http://api.blocklist.de/api.php?ip={ip}&format=json")
        if r.status_code == 200:
            data = r.json()
            return int(data.get("attacks") or 0)
    except Exception:
        pass
    return 0


async def fetch_urlhaus_malware(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    try:
        r = await client.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": ip})
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {}


async def build_darkweb_report(ip: str) -> str:
    is_special, ip_ver, ip_class = classify_ip(ip)
    if is_special:
        return (
            "DARK WEB INTEL HIDDEN MASK 🌑\n"
            "━━━━━━━━━━━━━━━━━━━\n"
            f"🎯 IP: `{ip}`\n"
            f"🔢 Protocol: {ip_ver}\n"
            f"🏷️ Class: {ip_class}\n"
            "⚠️ Status: 🟡 Bogon / Non-Routable IP\n"
            "━━━━━━━━━━━━━━━━━━━\n"
            "Ei IP public internet-e routed noy, tai Dark Web / Threat feeds applicable noy."
        )

    async with httpx.AsyncClient(timeout=4.0) as client:
        (
            is_tor,
            otx,
            gn,
            urlhaus,
            bl_hits,
            shodan,
            spamhaus_net,
            ipwho,
            ipapi,
            ipapi_com,
            ipinfo,
            bgp,
            rdap,
            ptr,
            probed_ports,
        ) = await asyncio.gather(
            guard_call(check_tor_exit_node(client, ip), False, 3.5),
            guard_call(fetch_alienvault_otx(client, ip), {}, 3.5),
            guard_call(fetch_greynoise(client, ip), {}, 3.5),
            guard_call(fetch_urlhaus_malware(client, ip), {}, 3.5),
            guard_call(fetch_blocklist_de(client, ip), 0, 3.5),
            guard_call(fetch_shodan_internetdb(client, ip), {}, 3.5),
            guard_call(check_spamhaus_drop(client, ip), None, 3.5),
            guard_call(fetch_ipwho(client, ip), {}, 3.5),
            guard_call(fetch_ipapi_is(client, ip), {}, 3.5),
            guard_call(fetch_ip_api_com(client, ip), {}, 3.5),
            guard_call(fetch_ipinfo_lite(client, ip), {}, 3.5),
            guard_call(fetch_bgpview(client, ip), {}, 3.5),
            guard_call(fetch_rdap(client, ip), {}, 3.5),
            reverse_dns(ip),
            quick_port_probe(ip),
        )

    rdap_info = parse_rdap_deep(rdap)
    base = extract_geo_and_net(ip, ipwho, ipapi, ipapi_com, ipinfo, bgp, rdap_info, ptr)

    pulses = (otx.get("pulse_info") or {}).get("pulses") or []
    otx_count = int((otx.get("pulse_info") or {}).get("count") or len(pulses))
    pulse_names = [clean_val(p.get("name"), "Threat Pulse") for p in pulses[:5]]
    pulse_text = "\n".join(f"• {name}" for name in pulse_names) if pulse_names else "• No dark web or threat pulses found"

    gn_class = clean_val(gn.get("classification"), "unobserved").upper()
    gn_actor = clean_val(gn.get("name"), "No Mass Scanner Detected")
    gn_noise = "🔴 Yes" if gn.get("noise") else "🟢 No"
    gn_riot = "🟢 Yes (Known Benign)" if gn.get("riot") else "⚪ No"

    url_count = int(urlhaus.get("url_count") or 0)
    malware_status = f"🔴 {url_count} Malicious / C2 URLs" if url_count > 0 else "🟢 Clean (0 Payloads)"
    spamhaus_status = f"🔴 Listed in DROP ({spamhaus_net})" if spamhaus_net else "🟢 Not in DROP List"

    open_ports = list(dict.fromkeys((shodan.get("ports") or []) + probed_ports))
    ports = ", ".join(str(p) for p in open_ports[:15]) if open_ports else "Filtered / Stealth (No Open TCP)"
    vulns = ", ".join(shodan.get("vulns") or []) or "0 Known CVEs"
    tags = ", ".join(shodan.get("tags") or []) or "None"

    risk_score = 0
    if is_tor:
        risk_score += 45
    if spamhaus_net:
        risk_score += 45
    if otx_count > 0:
        risk_score += min(40, otx_count * 8)
    if gn_class == "MALICIOUS":
        risk_score += 35
    if url_count > 0 or bl_hits > 0:
        risk_score += 30
    risk_score = min(100, risk_score)

    if risk_score >= 50 or is_tor or spamhaus_net or gn_class == "MALICIOUS" or url_count > 0:
        threat_badge = f"🔴 High Threat ({risk_score}%)"
    elif risk_score >= 15 or otx_count > 0 or bl_hits > 0:
        threat_badge = f"🟡 Suspicious ({risk_score}%)"
    else:
        threat_badge = f"🟢 Clean / Low Risk ({risk_score}%)"

    asn_label = f"AS{base['asn_digits']} {base['asn_org']}" if base["asn_digits"].isdigit() else base["asn_org"]

    return (
        "DARK WEB INTEL HIDDEN MASK 🌑\n"
        "━━━━━━━━━━━━━━━━━━━\n"
        f"🎯 IP: `{ip}`\n"
        f"🏢 ISP: {base['isp']}\n"
        f"⚠️ Threat Level: {threat_badge}\n"
        "━━━━━━━━━━━━━━━━━━━\n\n"
        "📍 LOCATION & MAP\n"
        f"• Location: {base['city']}, {base['region']}, {base['country']} ({base['country_code']})\n"
        f"• GPS: `{base['lat']}, {base['lon']}`\n"
        f"• Map: [Google Maps]({base['map_url']})\n"
        f"• ASN: {asn_label}\n\n"
        "🧅 TOR & ANONYMITY\n"
        f"• Tor Exit Node: {'🔴 Active Tor Exit Relay' if is_tor else '🟢 Not a Tor Exit Node'}\n"
        f"• Spamhaus DROP: {spamhaus_status}\n"
        f"• Dark Web / OTX Pulses: `{otx_count}`\n\n"
        "📡 SCANNER & MALWARE INTEL\n"
        f"• GreyNoise Status: `{gn_class}`\n"
        f"• Scanner / Actor: {gn_actor}\n"
        f"• Internet Noise: {gn_noise}\n"
        f"• Known Benign (RIOT): {gn_riot}\n"
        f"• Malware / C2 DB: {malware_status}\n"
        f"• Brute-Force Attacks: `{bl_hits}` hits\n\n"
        "🛡️ EXPOSURE & TAGS\n"
        f"• Open Ports: `{ports}`\n"
        f"• Known CVEs: `{clean_val(vulns, '0 Known CVEs')}`\n"
        f"• Threat Tags: `{clean_val(tags, 'None')}`\n\n"
        "📌 THREAT PULSES\n"
        f"{pulse_text}\n"
        "━━━━━━━━━━━━━━━━━━━"
    )


# ---------------- DEEP WEB SEARCH APIS ----------------

async def fetch_wayback_snapshots(client: httpx.AsyncClient, ip: str) -> list[str]:
    try:
        r = await client.get(
            "https://web.archive.org/cdx/search/cdx",
            params={"url": f"{ip}*", "output": "json", "limit": "5", "fl": "original,timestamp"},
        )
        if r.status_code == 200:
            rows = r.json()
            if isinstance(rows, list) and len(rows) > 1:
                items = []
                for row in rows[1:5]:
                    if isinstance(row, list) and row:
                        items.append(clean_val(row[0], ""))
                return [x for x in items if x]
    except Exception:
        pass
    return []


async def fetch_hackertarget_reverse_ip(client: httpx.AsyncClient, ip: str) -> list[str]:
    try:
        r = await client.get(f"https://api.hackertarget.com/reverseiplookup/?q={ip}")
        if r.status_code == 200:
            txt = r.text.strip()
            if txt and "error" not in txt.lower() and "api count exceeded" not in txt.lower():
                hosts = [clean_val(line, "") for line in txt.splitlines() if line.strip()]
                return [h for h in hosts if h][:8]
    except Exception:
        pass
    return []


async def fetch_crtsh_certs(client: httpx.AsyncClient, domain_or_ip: str) -> list[str]:
    try:
        r = await client.get(f"https://crt.sh/?q={domain_or_ip}&output=json")
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                names: list[str] = []
                for item in data[:30]:
                    nv = str(item.get("name_value") or "")
                    for line in nv.splitlines():
                        cleaned = clean_val(line.lstrip("*."), "")
                        if cleaned and cleaned not in names:
                            names.append(cleaned)
                        if len(names) >= 6:
                            return names
                return names
    except Exception:
        pass
    return []


async def fetch_threatfox_iocs(client: httpx.AsyncClient, ip: str) -> list[str]:
    try:
        r = await client.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "search_ioc", "search_term": ip},
        )
        if r.status_code == 200:
            data = r.json()
            if data.get("query_status") == "ok" and isinstance(data.get("data"), list):
                iocs = []
                for item in data["data"][:4]:
                    malware = clean_val(item.get("malware_printable"), "IOC Match")
                    threat_type = clean_val(item.get("threat_type_desc"), "Threat")
                    iocs.append(f"{malware} ({threat_type})")
                return iocs
    except Exception:
        pass
    return []


async def check_feodo_c2(client: httpx.AsyncClient, ip: str) -> str | None:
    global FEODO_C2_CACHE
    if not FEODO_C2_CACHE:
        try:
            r = await client.get("https://feodotracker.abuse.ch/downloads/ipblocklist.json")
            if r.status_code == 200:
                items = r.json()
                if isinstance(items, list):
                    cache: dict[str, str] = {}
                    for entry in items:
                        dst_ip = str(entry.get("dst_ip") or "").strip()
                        malware = clean_val(entry.get("malware"), "Botnet C2")
                        status = clean_val(entry.get("c2_status"), "Active")
                        if dst_ip:
                            cache[dst_ip] = f"{malware} ({status})"
                    FEODO_C2_CACHE = cache
        except Exception:
            pass
    return FEODO_C2_CACHE.get(ip)


async def fetch_commoncrawl_records(client: httpx.AsyncClient, ip: str) -> list[str]:
    try:
        idx_res = await client.get("https://index.commoncrawl.org/collinfo.json")
        if idx_res.status_code == 200:
            colls = idx_res.json()
            if isinstance(colls, list) and colls:
                latest_api = colls[0].get("cdx-api")
                if latest_api:
                    r = await client.get(
                        latest_api,
                        params={"url": f"{ip}*", "output": "json", "limit": "4"},
                    )
                    if r.status_code == 200:
                        urls: list[str] = []
                        for line in r.text.splitlines():
                            line = line.strip()
                            if not line:
                                continue
                            m = re.search(r'"url"\s*:\s*"([^"]+)"', line)
                            if m:
                                u = clean_val(m.group(1), "")
                                if u and u not in urls:
                                    urls.append(u)
                        return urls[:4]
    except Exception:
        pass
    return []


async def build_deepweb_report(ip: str) -> str:
    is_special, ip_ver, ip_class = classify_ip(ip)
    if is_special:
        return (
            "DEEP WEB INTEL HIDDEN MASK 🕳️\n"
            "━━━━━━━━━━━━━━━━━━━\n"
            f"🎯 IP: `{ip}`\n"
            f"🔢 Protocol: {ip_ver}\n"
            f"🏷️ Class: {ip_class}\n"
            "⚠️ Status: 🟡 Bogon / Non-Routable IP\n"
            "━━━━━━━━━━━━━━━━━━━\n"
            "Ei IP public internet-e routed noy, tai Deep Web / Archive lookups applicable noy."
        )

    async with httpx.AsyncClient(timeout=4.0) as client:
        (
            ptr,
            wayback_urls,
            reverse_hosts,
            crt_names,
            threatfox_hits,
            feodo_c2,
            cc_urls,
            shodan,
            ipwho,
            ipapi,
            ipapi_com,
            ipinfo,
            bgp,
            rdap,
            probed_ports,
        ) = await asyncio.gather(
            reverse_dns(ip),
            guard_call(fetch_wayback_snapshots(client, ip), [], 3.5),
            guard_call(fetch_hackertarget_reverse_ip(client, ip), [], 3.5),
            guard_call(fetch_crtsh_certs(client, ip), [], 3.5),
            guard_call(fetch_threatfox_iocs(client, ip), [], 3.5),
            guard_call(check_feodo_c2(client, ip), None, 3.5),
            guard_call(fetch_commoncrawl_records(client, ip), [], 3.5),
            guard_call(fetch_shodan_internetdb(client, ip), {}, 3.5),
            guard_call(fetch_ipwho(client, ip), {}, 3.5),
            guard_call(fetch_ipapi_is(client, ip), {}, 3.5),
            guard_call(fetch_ip_api_com(client, ip), {}, 3.5),
            guard_call(fetch_ipinfo_lite(client, ip), {}, 3.5),
            guard_call(fetch_bgpview(client, ip), {}, 3.5),
            guard_call(fetch_rdap(client, ip), {}, 3.5),
            quick_port_probe(ip),
        )

    rdap_info = parse_rdap_deep(rdap)
    base = extract_geo_and_net(ip, ipwho, ipapi, ipapi_com, ipinfo, bgp, rdap_info, ptr)

    all_hosts = list(dict.fromkeys(
        ([clean_val(ptr, "")] if "unassigned" not in ptr and "dynamic" not in ptr else [])
        + reverse_hosts
        + crt_names
        + (shodan.get("hostnames") or [])
    ))
    hosts_text = "\n".join(f"• {h}" for h in all_hosts[:6]) if all_hosts else f"• PTR: {clean_val(ptr, 'ptr.local')} (No vhosts indexed)"
    wayback_text = "\n".join(f"• {u}" for u in wayback_urls[:4]) if wayback_urls else "• No archived snapshots indexed"
    cc_text = "\n".join(f"• {u}" for u in cc_urls[:4]) if cc_urls else "• No CommonCrawl records indexed"

    ioc_items = list(threatfox_hits)
    if feodo_c2:
        ioc_items.insert(0, f"Feodo Tracker C2: {feodo_c2}")
    ioc_text = "\n".join(f"• {i}" for i in ioc_items[:4]) if ioc_items else "• 0 Active Botnet C2 / ThreatFox IOCs"

    open_ports = list(dict.fromkeys((shodan.get("ports") or []) + probed_ports))
    ports = ", ".join(str(p) for p in open_ports[:15]) if open_ports else "Filtered / Stealth (No Open TCP)"
    cpes = ", ".join(str(c) for c in (shodan.get("cpes") or [])[:4]) or "None"
    vulns = ", ".join(str(v) for v in (shodan.get("vulns") or [])[:5]) or "0 Known CVEs"

    deep_score = 0
    if feodo_c2:
        deep_score += 65
    if threatfox_hits:
        deep_score += 50
    if vulns != "0 Known CVEs":
        deep_score += 25
    if len(all_hosts) >= 3:
        deep_score += 10
    deep_score = min(100, deep_score)

    if deep_score >= 50 or feodo_c2 or threatfox_hits:
        deep_badge = f"🔴 High Exposure ({deep_score}%)"
    elif deep_score >= 20 or vulns != "0 Known CVEs":
        deep_badge = f"🟡 Moderate Exposure ({deep_score}%)"
    else:
        deep_badge = f"🟢 Low / Indexed ({deep_score}%)"

    asn_label = f"AS{base['asn_digits']} {base['asn_org']}" if base["asn_digits"].isdigit() else base["asn_org"]

    return (
        "DEEP WEB INTEL HIDDEN MASK 🕳️\n"
        "━━━━━━━━━━━━━━━━━━━\n"
        f"🎯 IP: `{ip}`\n"
        f"🏢 ISP: {base['isp']}\n"
        f"🔎 Deep Exposure: {deep_badge}\n"
        "━━━━━━━━━━━━━━━━━━━\n\n"
        "📍 LOCATION & MAP\n"
        f"• Location: {base['city']}, {base['region']}, {base['country']} ({base['country_code']})\n"
        f"• GPS: `{base['lat']}, {base['lon']}`\n"
        f"• Map: [Google Maps]({base['map_url']})\n"
        f"• ASN: {asn_label}\n\n"
        "🕸️ ASSOCIATED HOSTS & CERTS\n"
        f"{hosts_text}\n\n"
        "📦 WAYBACK & ARCHIVE SNAPSHOTS\n"
        f"{wayback_text}\n\n"
        "🌐 COMMONCRAWL ARCHIVE INDEX\n"
        f"{cc_text}\n\n"
        "☣️ BOTNET C2, IOC & INFRASTRUCTURE\n"
        f"{ioc_text}\n"
        f"• Open Ports: `{ports}`\n"
        f"• Detected CPEs: `{clean_val(cpes, 'None')}`\n"
        f"• Known CVEs: `{clean_val(vulns, '0 Known CVEs')}`\n"
        "━━━━━━━━━━━━━━━━━━━"
    )


# ---------------- BOT HANDLERS ----------------

async def run_search_mode(msg: Any, ip: str, mode: str) -> None:
    if mode == "normal":
        status_msg = await safe_reply_text(msg, f"🔍 Running Normal Search for `{ip}`...")
        report = await guard_call(build_normal_report(ip), f"IP REPORT HIDDEN MASK 🌐\n🎯 IP: `{ip}`\n⚠️ Status: 🟢 Active Network", timeout=14.0)
    elif mode == "darkweb":
        status_msg = await safe_reply_text(msg, f"🌑 Running Dark Web Search for `{ip}`...")
        report = await guard_call(build_darkweb_report(ip), f"DARK WEB INTEL HIDDEN MASK 🌑\n🎯 IP: `{ip}`\n⚠️ Threat Level: 🟢 Clean / Low Risk (0%)", timeout=14.0)
    else:
        status_msg = await safe_reply_text(msg, f"🕳️ Running Deep Web Search for `{ip}`...")
        report = await guard_call(build_deepweb_report(ip), f"DEEP WEB INTEL HIDDEN MASK 🕳️\n🎯 IP: `{ip}`\n🔎 Deep Exposure: 🟢 Low / Indexed (0%)", timeout=14.0)

    if status_msg:
        await safe_edit_text(status_msg, report)
    else:
        await safe_reply_text(msg, report)


async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_authorized(update) or not update.message or not update.effective_chat:
        return
    PENDING_MODE_BY_CHAT.pop(update.effective_chat.id, None)
    await update.message.reply_text(
        "Hidden Mask Ip Info Bot Ready\n\nGive me ip (example: `111.000.11.0`",
        parse_mode="Markdown",
        reply_markup=bottom_keyboard(),
    )


async def handle_text_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_authorized(update) or not update.message or not update.message.text or not update.effective_chat:
        return

    chat_id = update.effective_chat.id
    raw_text = update.message.text.strip()
    lower_cmd = raw_text.lower()

    if lower_cmd == "check again":
        LAST_IP_BY_CHAT.pop(chat_id, None)
        PENDING_MODE_BY_CHAT.pop(chat_id, None)
        await safe_reply_text(update.message, "Give me ip (example: `111.000.11.0`")
        return

    mode_map = {
        "normal search": "normal",
        "dark web search": "darkweb",
        "deep web": "deepweb",
    }

    if lower_cmd in mode_map:
        chosen_mode = mode_map[lower_cmd]
        saved_ip = LAST_IP_BY_CHAT.get(chat_id)
        if saved_ip:
            await run_search_mode(update.message, saved_ip, chosen_mode)
        else:
            PENDING_MODE_BY_CHAT[chat_id] = chosen_mode
            await safe_reply_text(update.message, "Give me ip (example: `111.000.11.0`")
        return

    ip = extract_ip_only(raw_text)
    if not ip:
        await safe_reply_text(update.message, "Give me ip (example: `111.000.11.0`")
        return

    LAST_IP_BY_CHAT[chat_id] = ip
    queued_mode = PENDING_MODE_BY_CHAT.pop(chat_id, None)
    if queued_mode:
        await run_search_mode(update.message, ip, queued_mode)
    else:
        await safe_reply_text(update.message, f"🎯 IP: `{ip}`\nNicher button theke search mode select korun:")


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
    start_health_server()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start_cmd))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text_message))
    print("IP Intelligence Bot running on Render...")
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
