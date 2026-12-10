# 🔒 Bitrix Ultimate Scanner

**Комплексный сканер уязвимостей для 1C-Bitrix CMS**

> ⚠️ **ТОЛЬКО ДЛЯ ЛЕГАЛЬНОГО ИСПОЛЬЗОВАНИЯ С РАЗРЕШЕНИЯ ВЛАДЕЛЬЦА СИСТЕМЫ**

## 📋 Описание

Bitrix Ultimate Scanner — объединённый инструмент для тестирования безопасности сайтов на 1C-Bitrix, созданный путём анализа и интеграции лучших практик из открытых проектов:

| Источник | Звёзды | Что взято |
|----------|--------|-----------|
| [k1rurk/check_bitrix](https://github.com/k1rurk/check_bitrix) | 102★ | Основа сканирования, SSRF, XSS, RCE векторы |
| [V3kt0r39/creepytrix](https://github.com/V3kt0r39/creepytrix) | 8★ | Модульная архитектура, SQLi, XXE, 1C интеграция |
| [snk0752/quick-tricks](https://github.com/snk0752/quick-tricks) | 25★ | Логика проверок (портировано из Go) |
| [mSnus/simple-virus-scanner](https://github.com/mSnus/simple-virus-scanner) | 38★ | Паттерны вирусов для CMS |
| [cleverg0d/bitrix-nuclei-templates](https://github.com/cleverg0d/bitrix-nuclei-templates) | - | Шаблоны проверок, CVE |
| [ErSilh0x/bitrixprobe](https://github.com/ErSilh0x/bitrixprobe) | - | Дополнительные проверки |

### 🛡️ Безопасность

**Удалены все вредоносные компоненты:**
- ❌ Загрузка веб-шеллов
- ❌ Автоматическая эксплуатация RCE
- ❌ Reverse shell payloads
- ❌ Деструктивные операции

**Оставлена только детекция уязвимостей для отчётности.**

## ✨ Возможности

### Модули сканирования

| Модуль | Описание |
|--------|----------|
| `recon` | Версия Bitrix, административные панели, структура |
| `info` | Утечки: конфиги, бэкапы, логи, .git, .env |
| `xss` | Reflected XSS в компонентах Bitrix |
| `ssrf` | Server-Side Request Forgery (требует OOB сервер) |
| `sqli` | SQL Injection detection |
| `redirect` | Open Redirect уязвимости |
| `rce` | Обнаружение RCE векторов (CVE-2022-27228, CVE-2023-1713) |
| `1c` | Безопасность интеграции с 1С |
| `auth` | Проверка аутентификации и регистрации |

### Ключевые особенности

- 🔄 Многопоточность для быстрого сканирования
- 📊 JSON отчёты для интеграции с CI/CD
- 🌐 Поддержка прокси (Burp Suite, OWASP ZAP)
- 🎨 Цветной вывод в терминале
- 🔗 OOB (Out-of-Band) тестирование для SSRF

## 📦 Установка

```bash
# Клонировать
git clone <repo>
cd bitrix-scanner

# Установить зависимости
pip install -r requirements.txt

# Проверить
python bitrix_ultimate_scanner.py --help
```

## 🎮 Использование

### Базовое сканирование

```bash
# Полное сканирование
python bitrix_ultimate_scanner.py -t https://example.com

# Сохранить отчёт в JSON
python bitrix_ultimate_scanner.py -t https://example.com -o report.json
```

### Выборочные модули

```bash
# Только разведка и утечки информации
python bitrix_ultimate_scanner.py -t https://example.com -m recon info

# Только XSS и SQL Injection
python bitrix_ultimate_scanner.py -t https://example.com -m xss sqli
```

### SSRF тестирование

```bash
# С Burp Collaborator или interactsh
python bitrix_ultimate_scanner.py -t https://example.com --oob https://your-oob-server.com
```

### Через прокси

```bash
# Для анализа в Burp Suite
python bitrix_ultimate_scanner.py -t https://example.com --proxy http://127.0.0.1:8080
```

## 📁 Структура проекта

```
bitrix-scanner/
├── bitrix_ultimate_scanner.py  # Основной сканер
├── requirements.txt            # Зависимости
├── README.md                   # Документация
│
├── check_bitrix/              # Оригинал k1rurk/check_bitrix
├── creepytrix/                # Оригинал V3kt0r39/creepytrix
├── quick-tricks/              # Оригинал snk0752/quick-tricks
├── simple-virus-scanner/      # Оригинал mSnus/simple-virus-scanner
├── bitrixprobe/               # Оригинал ErSilh0x/bitrixprobe
├── bitrix-nuclei-templates/   # Nuclei шаблоны
├── BitrixMassScanner/         # Массовый сканер
└── HVS-Bitrix/                # HVS инструмент
```

## 📊 Пример отчёта

```json
{
  "target": "https://example.com/",
  "bitrix_version": "22.0.300",
  "total_findings": 5,
  "findings_by_severity": {
    "critical": 1,
    "high": 2,
    "medium": 1,
    "low": 1,
    "info": 0
  },
  "findings": [
    {
      "title": "Information Disclosure: Database Connection",
      "severity": "CRITICAL",
      "url": "https://example.com/bitrix/php_interface/dbconn.php",
      "description": "Database credentials exposed",
      "recommendation": "Удалить или закрыть доступ к файлу"
    }
  ]
}
```

## 🔍 Известные CVE для Bitrix

| CVE | Описание | Модуль |
|-----|----------|--------|
| CVE-2022-27228 | RCE via vote/uf.php Object Injection | `rce` |
| CVE-2023-1713 | RCE via Insecure Temp File Creation | `rce` |
| CVE-2022-43959 | Various vulnerabilities | `info` |

## ⚖️ Лицензия

MIT License

## ⚠️ Disclaimer

Данный инструмент предназначен **исключительно для легального тестирования безопасности** с письменного разрешения владельца системы. Автор не несёт ответственности за неправомерное использование.
