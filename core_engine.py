#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ouVPN Core Engine
Общий модуль:
- Парсинг конфигов ТОЛЬКО VLESS из семи источников:
  1) VlessForU (bobrinaw)
  2) BlackVlessRus (igareck)
  3) FreeVpnAntiRkn (Hidashimora)
  4) WLUnlocker (blacklist_vpn1)
  5) WhiteCidrRu (igareck)
  6) BlackVlessRusMobile (igareck)
  7) AviaMasters (verified_configs)
- Тройная проверка доступности:
  1) Google (http://www.gstatic.com/generate_204)
  2) Telegram (https://t.me)
  3) Discord (https://discord.com/)
  В пинге выводится средний пинг за 3 проверки!
- Генерация названий с #ID в начале: #ID | Country ouVPN V2 (и ⚡ для скоростных)
- Сортировка: Европа ➔ Другие страны ➔ Россия (RU) ➔ Обходы (EU)
- Надёжный авто-sync при push на GitHub без ошибок non-fast-forward
"""

import os
import sys
import re
import ssl
import json
import base64
import time
import http.client
import zipfile
import io
import subprocess
import threading
import urllib.request
import urllib.parse
import urllib.error
from datetime import datetime, timezone, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed

# Список источников конфигов (VLESS + Hysteria2 / hy2; фокус на РФ, обходах и проверенных базах)
SOURCE_URLS = [
    # Базовые источники
    "https://raw.githubusercontent.com/bobrinaw/vlessforu/refs/heads/main/working_configs.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/Hidashimora/free-vpn-anti-rkn/refs/heads/main/configs/1.1.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/blacklist_vpn1.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-checked.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt",
    "https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/refs/heads/main/verified_configs.txt",
    "https://raw.githubusercontent.com/histeenn/VLESS-PO-GRIBI/refs/heads/main/deploy/subscriptions/1.txt",
    "https://raw.githubusercontent.com/histeenn/VLESS-PO-GRIBI/refs/heads/main/deploy/subscriptions/17.txt",
    "https://raw.githubusercontent.com/histeenn/VLESS-PO-GRIBI/refs/heads/main/deploy/subscriptions/24.txt",
    # Расширенные базы (РФ, белые списки, обходы CIDR/SNI, анти-РКН, Hysteria2)
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt",
    "https://raw.githubusercontent.com/Hidashimora/free-vpn-anti-rkn/main/configs/vpn.txt",
    "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt",
    "https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/main/ru_configs.txt",
    "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/ru.txt",
    "https://raw.githubusercontent.com/pie-with-jam/PulseProxy/refs/heads/main/githubmirror/30.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ru/vless.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ru/hysteria2.txt",
    "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/hysteria2.txt",
]

# Адреса для комплексной проверки доступности (Google, Telegram, Discord, Instagram, YouTube)
PING_TEST_URL_GOOGLE = "http://www.gstatic.com/generate_204"
PING_TEST_URL_TELEGRAM = "https://t.me"
PING_TEST_URL_DISCORD = "https://discord.com/"
PING_TEST_URL_INSTAGRAM = "https://www.instagram.com/"
PING_TEST_URL_YOUTUBE = "https://www.youtube.com/generate_204"

# Регулярка для выявления серверов обхода: EU, CIDR, *CIDR, LTE, SNI, Обход (любой регистр)
BYPASS_RE = re.compile(r'(?i)(\*?cidr|\blte\b|\bsni\b|обход)')

# Заглушки-разделители категорий
DUMMY_CATEGORY_PAID = "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?encryption=none&security=none&type=tcp#" + urllib.parse.quote("💎 ПЛАТНЫЕ СЕРВЕРА")
DUMMY_CATEGORY_MAIN = "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?encryption=none&security=none&type=tcp#%F0%9F%87%B8%F0%9F%87%B4%20%D0%9E%D0%A1%D0%9D%D0%9E%D0%92%D0%9D%D0%AB%D0%95%20%D0%A1%D0%95%D0%A0%D0%92%D0%95%D0%A0%D0%90"
DUMMY_CATEGORY_RU = "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?encryption=none&security=none&type=tcp#%F0%9F%87%B8%F0%9F%87%B4%20%D0%AE%D0%A2%D0%A3%D0%91%20%D0%91%D0%95%D0%97%20%D0%A0%D0%95%D0%9A%D0%9B%D0%90%D0%9C%D0%AB"
DUMMY_CATEGORY_BYPASS = "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?encryption=none&security=none&type=tcp#%F0%9F%87%B8%F0%9F%87%B4%20%D0%9E%D0%91%D0%A5%D0%9E%D0%94%20%D0%94%D0%9B%D0%AF%20%D0%91%D0%A1"

# Регулярка для извлечения эмодзи-флагов стран
FLAG_RE = re.compile(r'[\U0001F1E6-\U0001F1FF]{2}')

# Поддерживаемые протоколы (VLESS и Hysteria2)
VPN_SCHEMES = ("vless://", "hysteria2://", "hy2://")

# Список двухбуквенных кодов европейских государств (без России и без условного "EU")
EUROPEAN_COUNTRIES = {
    'AL', 'AD', 'AT', 'BY', 'BE', 'BA', 'BG', 'HR', 'CY', 'CZ',
    'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IS', 'IE', 'IT',
    'XK', 'LV', 'LI', 'LT', 'LU', 'MT', 'MD', 'MC', 'ME', 'NL',
    'MK', 'NO', 'PL', 'PT', 'RO', 'SM', 'RS', 'SK', 'SI', 'ES',
    'SE', 'CH', 'UA', 'GB', 'VA'
}


def get_base_dir() -> str:
    """Возвращает папку репозитория ouVPN."""
    return os.path.dirname(os.path.abspath(__file__))


def get_core_dir() -> str:
    """Возвращает папку для бинарников (xray)."""
    core_dir = os.path.join(get_base_dir(), "core")
    os.makedirs(core_dir, exist_ok=True)
    return core_dir


def get_xray_path() -> str:
    """Возвращает путь к исполняемому файлу xray."""
    name = "xray.exe" if sys.platform == "win32" else "xray"
    return os.path.join(get_core_dir(), name)


def ensure_xray_binary(on_status=None) -> str:
    """
    Проверяет наличие бинарника xray, если нет — скачивает официальный релиз.
    """
    xray_path = get_xray_path()
    if os.path.exists(xray_path):
        return xray_path

    if on_status:
        on_status("Загрузка Xray-core для проверки пинга...")

    is_win = sys.platform == "win32"
    asset_name = "Xray-windows-64.zip" if is_win else "Xray-linux-64.zip"
    download_url = f"https://github.com/XTLS/Xray-core/releases/download/v26.11.9/{asset_name}"

    req = urllib.request.Request(download_url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=90) as resp:
        zip_data = resp.read()

    binary_target = "xray.exe" if is_win else "xray"
    with zipfile.ZipFile(io.BytesIO(zip_data)) as z:
        for item in z.namelist():
            if item.lower() == binary_target:
                with open(xray_path, "wb") as f:
                    f.write(z.read(item))
                break

    if not is_win:
        os.chmod(xray_path, 0o755)

    if on_status:
        on_status("Xray-core успешно установлен.")

    return xray_path


def fetch_source_configs(urls: list[str] = None, timeout: int = 20) -> list[str]:
    """
    Параллельно скачивает VLESS и Hysteria2 конфиги из всех источников в списке,
    дедуплицирует по содержимому ссылки (без учета хеша).
    """
    if urls is None:
        urls = SOURCE_URLS

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Accept": "*/*"
    }

    def fetch_one(url: str) -> list[str]:
        clean_url = url
        if "github.com/" in clean_url and "/blob/" in clean_url:
            clean_url = clean_url.replace("github.com/", "raw.githubusercontent.com/").replace("/blob/", "/")
        if "refs/BLACK_VLESS_RUS.txt" in clean_url:
            clean_url = clean_url.replace("refs/BLACK_VLESS_RUS.txt", "main/BLACK_VLESS_RUS.txt")

        for attempt in range(1, 3):
            try:
                req = urllib.request.Request(clean_url, headers=headers)
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    content = resp.read().decode("utf-8", errors="ignore")
                    out = []
                    for line in content.splitlines():
                        s = line.strip()
                        if s and (s.lower().startswith(VPN_SCHEMES) or s.startswith("#")):
                            out.append(s)
                    return out
            except Exception:
                if attempt < 2:
                    time.sleep(0.6)
        return []

    all_lines = []
    seen_bases = set()

    with ThreadPoolExecutor(max_workers=min(10, max(1, len(urls)))) as executor:
        results = list(executor.map(fetch_one, urls))

    for lines in results:
        for line in lines:
            if line.lower().startswith(VPN_SCHEMES):
                base = line.split("#", 1)[0].strip()
                if base not in seen_bases:
                    seen_bases.add(base)
                    all_lines.append(line)
            elif line.startswith("#"):
                all_lines.append(line)

    return all_lines


def parse_source_metadata(lines: list[str]) -> dict:
    """Извлекает метаданные из шапок исходных файлов."""
    meta = {
        "source_count": 0,
        "source_update_time": "Неизвестно",
        "source_title": "ouVPN VLESS Bundle"
    }
    
    for line in lines:
        if not line.startswith("#"):
            continue
        line_clean = line.lstrip("#").strip()
        if "announce:" in line_clean or "Date/Time:" in line_clean:
            m_time = re.search(r'(\d{2}\.\d{2}\.\d{4}\s+\d{2}:\d{2}|\d{4}-\d{2}-\d{2}\s*/\s*\d{2}:\d{2})', line_clean)
            if m_time:
                meta["source_update_time"] = m_time.group(1)

    meta["source_count"] = sum(1 for l in lines if l.lower().startswith(VPN_SCHEMES))
    return meta


def extract_flag_and_country(raw_name: str) -> tuple[str | None, str | None]:
    """Извлекает эмодзи флага и двухбуквенный ISO код страны."""
    m = FLAG_RE.search(raw_name)
    if not m:
        return None, None
    flag = m.group(0)
    country_code = "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in flag)
    return flag, country_code


class ServerItem:
    """Класс представления одного VPN-сервера (только VLESS)."""
    def __init__(self, raw_url: str, source_id: int, is_paid: bool = False):
        self.raw_url = raw_url
        self.source_id = source_id
        scheme_raw = raw_url.split("://", 1)[0].lower() if "://" in raw_url else "vless"
        self.scheme = "hysteria2" if scheme_raw in ("hy2", "hysteria2") else scheme_raw
        self.is_paid = is_paid
        
        self.old_name = self._extract_old_name()
        self.flag, self.country_code = extract_flag_and_country(self.old_name)
        
        # Обходы: EU, CIDR, *CIDR, LTE, SNI (в любом регистре) или слово обход
        if self.is_paid:
            self.is_bypass = False
        else:
            self.is_bypass = (self.country_code == "EU" or bool(BYPASS_RE.search(self.old_name)))
            if self.is_bypass:
                self.flag = "🇪🇺"
                self.country_code = "EU"

        self.eu_num = 0
        
        self.selected = True
        self.is_fast = False
        
        # Данные проверки
        self.ping_ms = None
        self.ping_status = "не проверен"
        
    def _extract_old_name(self) -> str:
        if "#" in self.raw_url:
            return urllib.parse.unquote(self.raw_url.split("#", 1)[1])
        return ""

    def get_display_name(self) -> str:
        fast_mark = " ⚡" if self.is_fast else ""
        if self.is_paid:
            if self.country_code and self.flag:
                return f"#{self.source_id} | 💎 {self.country_code} {self.flag} ouVPN V2{fast_mark}"
            else:
                return f"#{self.source_id} | 💎 ouVPN V2{fast_mark}"
        elif self.is_bypass:
            num = self.eu_num if self.eu_num > 0 else self.source_id
            return f"#{self.source_id} | 🇪🇺 Обход №{num}{fast_mark}"
        elif self.country_code and self.flag:
            return f"#{self.source_id} | {self.country_code} {self.flag} ouVPN V2{fast_mark}"
        else:
            return f"#{self.source_id} | 🌐 ouVPN V2{fast_mark}"

    def build_export_url(self) -> str:
        new_name = self.get_display_name()
        base_url = self.raw_url.split("#", 1)[0]
        return f"{base_url}#{new_name}"

    def get_category_priority(self) -> int:
        if getattr(self, "is_paid", False):
            return 0
        if self.is_bypass:
            return 4
        if self.country_code == "RU":
            return 3
        if self.country_code in EUROPEAN_COUNTRIES:
            return 1
        return 2


def parse_all_servers(lines: list[str], start_id: int = 1) -> list[ServerItem]:
    """Парсит строки в список объектов ServerItem (VLESS, Hysteria2/hy2, с дедупликацией)."""
    servers = []
    source_counter = start_id - 1
    eu_counter = 0
    seen_bases = set()

    for line in lines:
        if line.startswith("#"):
            continue
        if not line.lower().startswith(VPN_SCHEMES):
            continue
            
        base = line.split("#", 1)[0].strip()
        if base in seen_bases:
            continue
        seen_bases.add(base)

        source_counter += 1
        item = ServerItem(line, source_counter)
        if item.is_bypass:
            eu_counter += 1
            item.eu_num = eu_counter
        servers.append(item)

    return servers


def get_paid_servers_path() -> str:
    """Возвращает путь к файлу с платными серверами."""
    return os.path.join(get_base_dir(), "paid_servers.txt")


def load_paid_servers_text() -> str:
    """Считывает содержимое paid_servers.txt."""
    path = get_paid_servers_path()
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return f.read()
        except Exception:
            return ""
    return ""


def save_paid_servers_text(text: str) -> None:
    """Сохраняет список платных серверов в paid_servers.txt."""
    path = get_paid_servers_path()
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        cleaned = text.strip()
        f.write(cleaned + "\n" if cleaned else "")


def parse_paid_servers(text_or_lines=None, start_id: int = 1) -> list[ServerItem]:
    """Парсит платные серверы из paid_servers.txt или переданных строк."""
    if text_or_lines is None:
        text_or_lines = load_paid_servers_text()
    if isinstance(text_or_lines, str):
        lines = [l.strip() for l in text_or_lines.splitlines() if l.strip()]
    else:
        lines = [l.strip() for l in text_or_lines if l.strip()]

    servers = []
    source_counter = start_id - 1
    seen_bases = set()

    for line in lines:
        if line.startswith("#") or not line.lower().startswith(VPN_SCHEMES):
            continue
        base = line.split("#", 1)[0].strip()
        if base in seen_bases:
            continue
        seen_bases.add(base)

        source_counter += 1
        item = ServerItem(line, source_counter, is_paid=True)
        servers.append(item)

    return servers


def convert_item_to_xray_outbound(item: ServerItem, tag: str) -> dict | None:
    """Конвертирует VLESS / Hysteria2 ServerItem в исходящий узел Xray (outbound)."""
    link = item.raw_url
    p = urllib.parse.urlparse(link)

    try:
        if item.scheme == "hysteria2":
            auth = urllib.parse.unquote(p.netloc.rsplit("@", 1)[0]) if "@" in p.netloc else ""
            hostport = p.netloc.rsplit("@", 1)[-1]
            if hostport.startswith("[") and "]" in hostport:
                host = hostport[1:hostport.index("]")]
                rest = hostport[hostport.index("]") + 1:]
                port_str = rest[1:] if rest.startswith(":") else "443"
            elif ":" in hostport:
                host, port_str = hostport.rsplit(":", 1)
            else:
                host, port_str = hostport, "443"
            port_first = re.split(r"[-,]", port_str)[0].strip() or "443"

            q_raw = urllib.parse.parse_qs(p.query)
            q = {k.lower(): v for k, v in q_raw.items()}
            getq = lambda k, d="": q.get(k.lower(), [d])[0]

            sni = getq("sni") or host
            insecure = getq("insecure", getq("allowinsecure", "0")).lower() in ("1", "true", "yes")
            alpn_raw = getq("alpn", "h3")
            alpn_list = [a.strip() for a in alpn_raw.split(",") if a.strip()] or ["h3"]

            return {
                "tag": tag,
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": host,
                    "port": int(port_first)
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": sni,
                        "alpn": alpn_list,
                        "allowInsecure": insecure
                    },
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": auth
                    }
                }
            }

        userinfo, hostport = p.netloc.split("@", 1)
        host, port = (hostport.split(":", 1) if ":" in hostport else (hostport, "443"))
        q = urllib.parse.parse_qs(p.query)
        getq = lambda k, d="": q.get(k, [d])[0]

        outbound = {
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": host,
                    "port": int(port),
                    "users": [{
                        "id": userinfo,
                        "encryption": getq("encryption", "none"),
                        "flow": getq("flow", "")
                    }]
                }]
            },
            "streamSettings": {
                "network": getq("type", "tcp"),
                "security": getq("security", "none")
            }
        }
        sec = getq("security")
        if sec == "reality":
            outbound["streamSettings"]["realitySettings"] = {
                "serverName": getq("sni"),
                "fingerprint": getq("fp", "chrome"),
                "publicKey": getq("pbk"),
                "shortId": getq("sid"),
                "spiderX": getq("spx")
            }
        elif sec == "tls":
            outbound["streamSettings"]["tlsSettings"] = {
                "serverName": getq("sni"),
                "fingerprint": getq("fp", "chrome")
            }

        net = getq("type", "tcp")
        if net == "ws":
            outbound["streamSettings"]["wsSettings"] = {
                "path": getq("path", "/"),
                "headers": {"Host": getq("host", "")}
            }
        elif net == "grpc":
            outbound["streamSettings"]["grpcSettings"] = {
                "serviceName": getq("serviceName", ""),
                "multiMode": getq("mode", "") == "multi"
            }
        elif net in ("xhttp", "http"):
            outbound["streamSettings"]["httpSettings"] = {
                "path": getq("path", "/"),
                "host": [getq("host", "")] if getq("host") else []
            }
        return outbound
    except Exception:
        return None


def _measure_gstatic_ping(port_num: int, timeout: int) -> tuple[bool, int]:
    """
    Измеряет задержку как в Happ / v2rayNG (HTTP GET gstatic generate_204 с keep-alive):
    1) Первый запрос прогревает туннель (с 1 повтором при кратковременном сбое).
    2) Второй запрос по тому же keep-alive соединению измеряет чистый RTT без лишнего handshake.
    """
    for attempt in range(2):
        conn = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port_num, timeout=timeout)
            req_headers = {
                "Host": "www.gstatic.com",
                "User-Agent": "Mozilla/5.0",
                "Connection": "keep-alive",
            }
            # 1. Прогрев / базовый замер
            t0 = time.perf_counter()
            conn.request("GET", PING_TEST_URL_GOOGLE, headers=req_headers)
            resp = conn.getresponse()
            resp.read()
            if resp.status not in (200, 204):
                if attempt == 0:
                    time.sleep(0.15)
                continue
            cold_ms = max(1, int(round((time.perf_counter() - t0) * 1000)))

            # 2. Тёплый замер по уже установленному туннелю (ближе всего к пингу в Happ)
            try:
                t1 = time.perf_counter()
                conn.request("GET", PING_TEST_URL_GOOGLE, headers=req_headers)
                resp2 = conn.getresponse()
                resp2.read()
                if resp2.status in (200, 204):
                    warm_ms = max(1, int(round((time.perf_counter() - t1) * 1000)))
                    return True, min(cold_ms, warm_ms)
            except Exception:
                pass

            return True, cold_ms
        except Exception:
            if attempt == 0:
                time.sleep(0.15)
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
    return False, 0


def _check_single_service(opener, url: str, timeout: int) -> bool:
    """Лёгкая проверка доступности сервиса (HEAD с фолбэком на GET и 1 повтором)."""
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/125.0.0.0"}
    for attempt in range(2):
        for method in ("HEAD", "GET"):
            try:
                req = urllib.request.Request(url, headers=headers, method=method)
                with opener.open(req, timeout=timeout) as resp:
                    status = resp.status
                    if method == "HEAD" and status == 405:
                        continue
                    # Любой прямой HTTP-ответ (кроме proxy auth 407) означает, что сайт ответил через туннель
                    return 200 <= status < 500 and status != 407
            except urllib.error.HTTPError as he:
                if method == "HEAD" and he.code == 405:
                    continue
                if 200 <= he.code < 500 and he.code != 407:
                    return True
                break
            except Exception:
                break
        if attempt == 0:
            time.sleep(0.15)
    return False


def _check_reachability(opener, timeout: int) -> tuple[bool, int]:
    """
    Проверяет реальный доступ в интернет через 4 сервиса:
    Telegram, YouTube, Discord, Instagram.
    Чтобы рабочие серверы не отсеивались из-за разового 429/Cloudflare на одном сайте,
    сервер считается рабочим при ответе минимум 2 из 4 сервисов.
    """
    targets = (
        PING_TEST_URL_TELEGRAM,
        PING_TEST_URL_YOUTUBE,
        PING_TEST_URL_DISCORD,
        PING_TEST_URL_INSTAGRAM,
    )
    svc_timeout = max(3, min(timeout, 5))
    passed = 0
    for url in targets:
        if _check_single_service(opener, url, svc_timeout):
            passed += 1
    return (passed >= 2), passed


def _probe_targets(opener, timeout: int, is_bypass: bool = False) -> tuple[bool, int, str]:
    """Совместимая обёртка для проверки доступности (Google + 4 сервиса)."""
    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(PING_TEST_URL_GOOGLE, headers={"User-Agent": "Mozilla/5.0"})
        with opener.open(req, timeout=timeout) as resp:
            if resp.status not in (200, 204):
                return False, 0, "Таймаут (Google)"
            g_ms = max(1, int(round((time.perf_counter() - t0) * 1000)))
    except Exception:
        return False, 0, "Таймаут (Google)"

    if is_bypass:
        return True, g_ms, "OK"

    ok, passed = _check_reachability(opener, timeout)
    if not ok:
        return False, 0, f"Блок ({passed}/4)"
    return True, g_ms, f"{passed}/4"


def test_servers_ping_xray(
    servers: list[ServerItem],
    on_progress=None,
    on_status=None,
    timeout: int = 5,
    batch_size: int = 80,
    stop_event: threading.Event = None
):
    """
    Улучшенная проверка через Xray (ближе к Happ по пингу и без ложных отсевов):
    - Раунд 1:
      1) Пинг измеряется по gstatic generate_204 с keep-alive (прогрев + тёплый замер, 1 повтор).
      2) Для обходов (is_bypass=True) этого достаточно.
      3) Для остальных проверяется доступность TG, YouTube, Discord, Instagram (лёгкий HEAD,
         достаточно >= 2 из 4 ответов — разовый 429/Cloudflare на одном сайте не убивает рабочий сервер).
    - Короткая пауза 3 сек (для стабильности) и Раунд 2 (повторный тёплый замер generate_204 с 1 повтором).
    """
    xray_path = ensure_xray_binary()
    core_dir = get_core_dir()
    
    total = len(servers)
    completed = 0
    base_port = 25000

    for start_idx in range(0, total, batch_size):
        if stop_event and stop_event.is_set():
            break

        chunk = servers[start_idx:start_idx + batch_size]
        inbounds = []
        outbounds = []
        routing_rules = []
        port_map = {}

        for i, item in enumerate(chunk):
            p = base_port + (start_idx + i) % 15000
            tag = f"proxy_{p}"
            out = convert_item_to_xray_outbound(item, tag)
            if not out:
                item.ping_status = "Ошибка формата"
                item.ping_ms = None
                continue

            inbounds.append({
                "tag": f"in_{p}",
                "port": p,
                "listen": "127.0.0.1",
                "protocol": "http"
            })
            outbounds.append(out)
            routing_rules.append({
                "type": "field",
                "inboundTag": [f"in_{p}"],
                "outboundTag": tag
            })
            port_map[item] = p

        if not inbounds:
            continue

        cfg_name = f"test_cfg_{start_idx}.json"
        cfg_path = os.path.join(core_dir, cfg_name)
        cfg_data = {
            "log": {"loglevel": "none"},
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": {"rules": routing_rules}
        }
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg_data, f)

        proc = subprocess.Popen(
            [xray_path, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        time.sleep(0.9)

        round1_results = {}

        def run_round1(srv: ServerItem, port_num: int):
            if stop_event and stop_event.is_set():
                return
            ok_g, ping1 = _measure_gstatic_ping(port_num, timeout)
            if not ok_g:
                srv.ping_ms = None
                srv.ping_status = "Таймаут (Google)"
                return

            if srv.is_bypass:
                srv.ping_ms = ping1
                srv.ping_status = f"{ping1} ms (обход)"
                return

            proxy_handler = urllib.request.ProxyHandler({
                "http": f"http://127.0.0.1:{port_num}",
                "https": f"http://127.0.0.1:{port_num}"
            })
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            opener = urllib.request.build_opener(
                proxy_handler,
                urllib.request.HTTPSHandler(context=ssl_ctx)
            )
            ok_reach, passed = _check_reachability(opener, timeout)
            if ok_reach:
                round1_results[srv] = (ping1, port_num, passed)
                srv.ping_status = f"Р1: {ping1} ms ({passed}/4)"
            else:
                srv.ping_ms = None
                srv.ping_status = f"Блок ({passed}/4)"

        with ThreadPoolExecutor(max_workers=min(60, len(port_map))) as executor:
            futures = [executor.submit(run_round1, srv, port_map[srv]) for srv in port_map]
            for fut in as_completed(futures):
                if stop_event and stop_event.is_set():
                    break

        # Короткая пауза 3 сек перед повторным замером стабильности (быстрее на 5к серверах)
        if round1_results and not (stop_event and stop_event.is_set()):
            for step in range(6):
                if stop_event and stop_event.is_set():
                    break
                if on_status and step % 2 == 0:
                    on_status(f"Стабилизация 3 сек перед замером 2 (осталось {3 - step // 2} сек)...")
                time.sleep(0.5)

        def run_round2(srv: ServerItem):
            if stop_event and stop_event.is_set():
                return
            ping1, port_num, passed = round1_results[srv]
            ok2, ping2 = _measure_gstatic_ping(port_num, timeout)
            if ok2:
                # Берём минимум из двух тёплых замеров (убирает скачки холодного DNS/handshake, ближе к пингу в Happ)
                final_ms = min(ping1, ping2)
                srv.ping_ms = final_ms
                srv.ping_status = f"{final_ms} ms ({passed}/4)"
            else:
                srv.ping_ms = None
                srv.ping_status = f"Нестабильный ({passed}/4)"

        if round1_results and not (stop_event and stop_event.is_set()):
            with ThreadPoolExecutor(max_workers=min(40, len(round1_results))) as executor2:
                futures2 = [executor2.submit(run_round2, srv) for srv in round1_results]
                for fut in as_completed(futures2):
                    pass

        completed += len(port_map)
        if on_progress:
            on_progress(completed, total)

        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()
        try:
            os.remove(cfg_path)
        except Exception:
            pass


def sort_servers_by_user_rules(servers: list[ServerItem]) -> list[ServerItem]:
    """
    Сортировка серверов по правилу:
    1. Наверху — европейские страны (кроме РФ), отсортированные по пингу (наименьший пинг первым).
    2. Затем — другие страны мира (US, CA и т.д.).
    3. Ниже — российские сервера (RU).
    4. В самом низу — обходы (EU Обход №...).
    """
    def sort_key(s: ServerItem):
        cat = s.get_category_priority()
        ping_val = s.ping_ms if s.ping_ms is not None else 999999
        return (cat, ping_val, s.source_id)

    return sorted(servers, key=sort_key)


def render_heading_text(heading_template: str, count: int, interval: int = 1, comment: str = "") -> str:
    """Подставляет переменные времени МСК, количества серверов и опциональный комментарий в шаблон шапки."""
    msk_tz = timezone(timedelta(hours=3))
    now = datetime.now(msk_tz)

    clean_comment = comment.strip() if comment else ""
    comment_line = f"# Комментарий: {clean_comment}" if clean_comment else ""
    announce_text = f"Обновлено: {now.strftime('%Y-%m-%d %H:%M')} (МСК)" + (f" | {clean_comment}" if clean_comment else "")

    vars_dict = {
        "count": str(count),
        "servers_count": str(count),
        "interval": str(interval),
        "date": now.strftime("%Y-%m-%d"),
        "date_dot": now.strftime("%d.%m.%Y"),
        "time": now.strftime("%H:%M"),
        "hh:mm": now.strftime("%H:%M"),
        "time_full": now.strftime("%H:%M:%S"),
        "datetime": f"{now.strftime('%Y-%m-%d')} / {now.strftime('%H:%M')} (Moscow)",
        "year": now.strftime("%Y"),
        "month": now.strftime("%m"),
        "day": now.strftime("%d"),
        "hour": now.strftime("%H"),
        "minute": now.strftime("%M"),
        "comment": clean_comment,
        "comment_line": comment_line,
        "announce": announce_text,
    }

    lines = heading_template.splitlines()
    clean_lines = []
    for line in lines:
        if "---" in line and ("ИНСТРУКЦИЯ" in line or "VARIABLES" in line or "ДОСТУПНЫЕ ПЕРЕМЕННЫЕ" in line):
            break
        clean_lines.append(line)

    heading_text = "\n".join(clean_lines).strip()
    for key, val in vars_dict.items():
        heading_text = heading_text.replace(f"{{{key}}}", val)
        heading_text = heading_text.replace(f"{{{key.upper()}}}", val)

    final_lines = []
    prev_blank = False
    for line in heading_text.splitlines():
        if line.strip():
            final_lines.append(line)
            prev_blank = False
        elif not prev_blank and final_lines:
            # Не допускаем пустых строк внутри шапки
            pass

    return "\n".join(final_lines).strip()


def save_and_push_servers(selected_servers: list[ServerItem], on_status=None, comment: str = "", preserve_order: bool = False) -> tuple[bool, str]:
    """
    Формирует ouvpn.txt с заглушками-категориями (🇸🇴), коммитит и пушит на GitHub.
    Автоматически синхронизирует ветку с origin/main перед записью, предотвращая ошибки non-fast-forward.
    """
    base_dir = get_base_dir()
    heading_file = os.path.join(base_dir, "heading.txt")
    output_file = os.path.join(base_dir, "ouvpn.txt")

    if not selected_servers:
        return False, "Не выбрано ни одного сервера для сохранения!"

    if on_status:
        on_status("Синхронизация с GitHub перед публикацией...")

    # 1. Отменяем любые зависшие rebase / merge в локальном репозитории
    try:
        subprocess.run(["git", "rebase", "--abort"], cwd=base_dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "merge", "--abort"], cwd=base_dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass

    # 2. Получаем актуальный origin/main и аккуратно выравниваем HEAD
    try:
        subprocess.run(["git", "fetch", "origin", "main"], cwd=base_dir, check=True)
        subprocess.run(["git", "reset", "--mixed", "origin/main"], cwd=base_dir, check=True)
    except Exception as ex:
        return False, f"Ошибка синхронизации с GitHub (fetch/reset): {ex}"

    if on_status:
        on_status("Формирование разделов с заглушками категорий 🇸🇴...")

    if preserve_order:
        active_list = list(selected_servers)
    else:
        active_list = sort_servers_by_user_rules(selected_servers)

    # 3. Разделение на категории с заглушками:
    # 0. 💎 ПЛАТНЫЕ СЕРВЕРА (при наличии)
    # 1. 🇸🇴 ОСНОВНЫЕ СЕРВЕРА (Европейские и международные)
    # 2. 🇸🇴 ЮТУБ БЕЗ РЕКЛАМЫ (Россия RU)
    # 3. 🇸🇴 ОБХОД ДЛЯ БС (Обходы EU, CIDR, LTE, SNI)
    paid_servers = [s for s in active_list if getattr(s, "is_paid", False)]
    main_servers = [s for s in active_list if not getattr(s, "is_paid", False) and not s.is_bypass and s.country_code != "RU"]
    ru_servers = [s for s in active_list if not getattr(s, "is_paid", False) and not s.is_bypass and s.country_code == "RU"]
    bypass_servers = [s for s in active_list if not getattr(s, "is_paid", False) and s.is_bypass]

    export_lines = []
    if paid_servers:
        export_lines.append(DUMMY_CATEGORY_PAID)
        export_lines.extend([s.build_export_url() for s in paid_servers])
    if main_servers:
        export_lines.append(DUMMY_CATEGORY_MAIN)
        export_lines.extend([s.build_export_url() for s in main_servers])
    if ru_servers:
        export_lines.append(DUMMY_CATEGORY_RU)
        export_lines.extend([s.build_export_url() for s in ru_servers])
    if bypass_servers:
        export_lines.append(DUMMY_CATEGORY_BYPASS)
        export_lines.extend([s.build_export_url() for s in bypass_servers])

    default_template = (
        "# profile-title: ouVPN V2\n"
        "# profile-update-interval: {interval}\n"
        "#subscription-userinfo: download=0; total=0;\n"
        "# Date/Time: {date} / {time} (Moscow)\n"
        "{comment_line}\n"
        "# Количество: {count}\n"
        "# profile-web-page-url: https://oulan1.github.io/ouVPN/\n"
        "# support-url: https://t.me/oulanGift\n"
        "# announce: {announce}\n"
    )
    try:
        with open(heading_file, "r", encoding="utf-8") as f:
            template = f.read()
    except Exception:
        template = default_template

    rendered_head = render_heading_text(template, count=len(active_list), interval=1, comment=comment)
    content = rendered_head + "\n\n\n" + "\n".join(export_lines) + "\n"

    with open(output_file, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)

    if on_status:
        on_status(f"Файл ouvpn.txt записан ({len(active_list)} серв.). Отправка на GitHub...")

    try:
        subprocess.run(["git", "add", "ouvpn.txt"], cwd=base_dir, check=True)
        commit_msg = f"Ручное обновление рабочих серверов ouVPN [{len(active_list)} шт.] [skip ci]"
        subprocess.run(["git", "commit", "-m", commit_msg], cwd=base_dir, check=True)
        
        # Отправляем в репозиторий
        push_res = subprocess.run(["git", "push", "origin", "main"], cwd=base_dir, capture_output=True, text=True)
        if push_res.returncode != 0:
            # На случай конкурентного коммита — выполняем rebase с приоритетом нашего ouvpn.txt
            subprocess.run(["git", "pull", "--rebase", "-X", "theirs", "origin", "main"], cwd=base_dir)
            push_res2 = subprocess.run(["git", "push", "origin", "main"], cwd=base_dir, capture_output=True, text=True)
            if push_res2.returncode != 0:
                return False, f"Ошибка при push на GitHub:\n{push_res2.stderr.strip()}"

        return True, f"Успешно сохранено и отправлено на GitHub! Всего активных серверов: {len(active_list)}"
    except Exception as ex:
        return False, f"Ошибка Git: {ex}"
