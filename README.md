# 🛡️ Bitrix Security Scanner v2.1

Комплексный сканер уязвимостей для 1C-Bitrix CMS.

## ✨ Возможности

- **🔐 Детекция административных консолей** - проверяет статус доступа (открыт/требует авторизации/заблокирован)
- **💥 RCE векторы** - CVE-2022-27228, CVE-2023-1713 и другие
- **🌐 SSRF** - URL Preview, HTML Editor
- **📄 Чувствительные файлы** - конфиги, бэкапы, .git, логи
- **⚡ XSS** - Reflected XSS в компонентах
- **🔄 Open Redirect** - редиректы на внешние сайты
- **📊 JSON отчёты** - для интеграции в CI/CD
- **🎯 Exploit Mode (NEW)** - read-only эксплуатация найденных уязвимостей

## 🚀 Установка

```bash
git clone https://github.com/krolchonok/bitrix-scanner.git
cd bitrix-scanner
pip install -r requirements.txt
```

## 📖 Использование

### Полное сканирование

```bash
python bitrix_scanner.py -t https://example.com
```

### Только проверка админки

```bash
python bitrix_scanner.py -t https://example.com -m admin
```

### С OOB сервером для SSRF

```bash
python bitrix_scanner.py -t https://example.com --oob https://your-burp-collaborator.com
```

### Сохранение отчёта

```bash
python bitrix_scanner.py -t https://example.com -o report.json
```

### Через прокси

```bash
python bitrix_scanner.py -t https://example.com --proxy http://127.0.0.1:8080
```

### 🎯 Режим эксплуатации (read-only)

```bash
python bitrix_scanner.py -t https://example.com --exploit
```

**Что делает `--exploit`:**
- Сканирует внутреннюю сеть через SSRF (127.0.0.1, 192.168.x.x, 10.x.x.x)
- Проверяет доступ к Cloud Metadata (AWS/GCP/Azure)
- Пробует читать локальные файлы (/etc/passwd)
- Извлекает информацию из открытых админ-консолей

**⚠️ Не делает:**
- Не загружает файлы (web shells)
- Не модифицирует данные
- Не создаёт пользователей
- Не оставляет persistence

**Что чистить после:**
- Только логи HTTP-запросов на сервере
- Bitrix event log (b_event_log)

## 📋 Модули

| Модуль | Описание |
|--------|----------|
| `version` | Определение версии Bitrix |
| `admin` | Проверка административных консолей |
| `rce` | RCE векторы (vote, html_editor, upload) |
| `ssrf` | SSRF уязвимости |
| `files` | Чувствительные файлы |
| `xss` | XSS уязвимости |
| `redirect` | Open Redirect |

## 📊 Пример вывода

```
============================================================
ADMIN CONSOLES / АДМИНИСТРАТИВНЫЕ КОНСОЛИ
============================================================

Эндпоинт                                                Статус       HTTP  Критичность
------------------------------------------------------------------------------------------
bitrix/admin/php_command_line.php                       ✅ AUTH      302   CRITICAL
bitrix/admin/index.php                                  ✅ AUTH      302   HIGH
bitrix/admin/fileman_admin.php                          🔒 BLOCKED   403   CRITICAL
bitrix/tools/vote/uf.php                                ⚪ N/A       404   CRITICAL
------------------------------------------------------------------------------------------

Итого:
  ✅ Требует авторизации: 12
  🔒 Заблокировано: 3
```

## 🔴 Статусы доступа

| Статус | Значение | Действие |
|--------|----------|----------|
| 🔴 OPEN | Доступен без авторизации | **КРИТИЧНО! Закрыть немедленно!** |
| ✅ AUTH | Редирект на авторизацию | Норма |
| 🔒 BLOCKED | 403 Forbidden | Хорошо защищён |
| ⚪ N/A | 404 Not Found | Файл отсутствует |

## ⚠️ Disclaimer

Только для легального тестирования с разрешения владельца системы!

## 📜 License

MIT

## 🔗 Ссылки

- [1C-Bitrix Security](https://www.bitrix24.com/security/)
- [CVE-2022-27228](https://nvd.nist.gov/vuln/detail/CVE-2022-27228)
- [CVE-2023-1713](https://nvd.nist.gov/vuln/detail/CVE-2023-1713)
