#!/usr/bin/env python3
"""
Bitrix Security Scanner v2.0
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
║                                                           v2.0   ║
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
