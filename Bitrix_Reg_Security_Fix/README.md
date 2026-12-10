## Bitrix Reg Security Fix (v0.0.7 beta)

### RU

### Описание

Скрипт предназначен для частичного устранения уязвимостей и нежелательной активности в установках 1C-Bitrix. Он выполняет три основные операции:

1. **Файловая защита (.htaccess)**

   * Находит Bitrix root-пути через nginx-конфигурации
   * Создаёт или обновляет `.htaccess`
   * Блокирует доступ к демо- и регистрационным скриптам

2. **Очистка MySQL**

   * Ищет пользователей `bitrixsupport_%` в таблице `b_user`
   * Поддерживает локальный MySQL и Docker-контейнеры
   * Удаление выполняется только с подтверждением

3. **Блокировка регистрации через nginx**

   * Блокирует запросы `?register=yes` на уровне nginx
   * Поддерживает стандартные конфигурации и ISPManager
   * Выполняет проверку `nginx -t` до и после изменений

---

### Особенности

* Проверка root-прав
* Lock-файл для защиты от параллельного запуска
* Поддержка Docker MySQL окружений
* Автоматическое определение Bitrix-путей в nginx
* Откат конфигурации nginx при ошибке

---

### Важно

* Скрипт может повлиять на работу сайта
* Рекомендуется тестирование перед использованием в production
* Все изменения выполняются с подтверждением пользователя

---

## EN

### Description

This script provides partial mitigation for security issues and unwanted activity in 1C-Bitrix installations. It performs three main actions:

1. **Filesystem protection (.htaccess)**

   * Detects Bitrix root paths from nginx configuration
   * Creates or updates `.htaccess` files
   * Blocks access to demo and registration-related scripts

2. **MySQL cleanup**

   * Searches for `bitrixsupport_%` users in `b_user` table
   * Supports both local MySQL and Docker-based environments
   * Deletion requires explicit user confirmation

3. **Nginx registration blocking**

   * Blocks `?register=yes` requests at nginx level
   * Supports standard configs and ISPManager setups
   * Runs `nginx -t` validation before and after changes

---

### Features

* Root privilege validation
* Lock file to prevent concurrent execution
* Docker MySQL support
* Automatic Bitrix path discovery in nginx configs
* Automatic rollback on nginx configuration failure

---

### Important

* This script may affect site functionality
* Testing in staging environment is strongly recommended
* All destructive actions require user confirmation
