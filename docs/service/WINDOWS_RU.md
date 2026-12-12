# Turnable Service на Windows &nbsp;·&nbsp; [🇬🇧 EN](WINDOWS.md)
## Установка
1. Скачай последний Windows бинарник с [releases](https://github.com/TheAirBlow/Turnable/releases)
2. Создай папку для Turnable (например, `C:\Turnable`)
3. Распакуй бинарник в эту папку
4. Открой Command Prompt или PowerShell в этой папке

> [!NOTE]
> Turnable работает только на Windows 10 и выше.

## Конфигурация
Создай файл конфигурации сервиса (`service.json`) в папке Turnable:
```json
{
  "listen_addr": "127.0.0.1:9000"
}
```

Unix сокеты не поддерживаются на Windows. Используй `listen_addr` с TCP конечной точкой. Для аутентификации и шифрования смотри [гайд по настройке сервиса](SETUP_RU.md).

## Запуск сервиса
```cmd
turnable.exe service server -c service.json
```

Для указания пользовательского пути конфигурации и сохранения экземпляров:
```cmd
turnable.exe service server -c C:\Turnable\service.json -p
```

Доступные флаги:
```
-c, --config string   путь к JSON файлу конфигурации (по умолчанию "service.json")
-p, --persist         сохранять экземпляры в директорию данных и восстанавливать при запуске
-V, --verbose         включить подробное логирование отладки
```

## Запуск как Windows сервис
Используя NSSM (Non-Sucking Service Manager):

### Шаг 1: Скачай NSSM
Скачай NSSM с [nssm.cc/download](https://nssm.cc/download) и распакуй его.

### Шаг 2: Установи сервис
Открой PowerShell **как администратор** и выполни:
```powershell
cd C:\path\to\nssm\win64
.\nssm.exe install Turnable "C:\Turnable\turnable.exe" `
  "service server -c C:\Turnable\service.json -p"
```

### Шаг 3: Сконфигурируй сервис
```powershell
# Установить автоматический перезапуск при ошибке
.\nssm.exe set Turnable Start SERVICE_AUTO_START
.\nssm.exe set Turnable AppRestartDelay 5000

# Перенаправить логи в файл
.\nssm.exe set Turnable AppStdout C:\Turnable\logs\turnable.log
.\nssm.exe set Turnable AppStderr C:\Turnable\logs\turnable.log
mkdir C:\Turnable\logs -ErrorAction SilentlyContinue
```

### Шаг 4: Запусти сервис
```powershell
.\nssm.exe start Turnable
```

Управление сервисом:
```powershell
# Проверить статус
.\nssm.exe status Turnable

# Остановить
.\nssm.exe stop Turnable

# Перезагрузить
.\nssm.exe restart Turnable

# Удалить сервис
.\nssm.exe remove Turnable confirm
```

## Конфигурация брандмауэра
Разреши Turnable через Windows Firewall:
1. Перейди в Control Panel > Windows Defender Firewall > Advanced settings
2. Нажми "Inbound Rules" > "New Rule"
3. Выбери "Port" и выбери TCP
4. Укажи твой порт (например, 9000)
5. Разреши соединение

Или через PowerShell (как администратор):
```powershell
New-NetFirewallRule -DisplayName "Turnable Service" `
  -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9000
```

## Подключение с CLI клиентом
В новом Command Prompt или окне PowerShell:
```cmd
turnable.exe service client --address 127.0.0.1:9000
```

С аутентификацией:
```cmd
turnable.exe service client --address 127.0.0.1:9000 `
  --pub-key client_pub_key_base64 `
  --priv-key client_priv_key_base64
```

## Просмотр логов
Если ты сконфигурировал NSSM для логирования в файл:
```powershell
Get-Content C:\Turnable\logs\turnable.log -Tail 50 -Wait
```

Или в PowerShell:
```powershell
Get-EventLog -LogName Application -Source Turnable -Newest 50
```

Просмотр постоянных логов инстансов из CLI клиента:
```bash
turnable.exe service client --address 127.0.0.1:9000
> logs
```

## Решение проблем
- **Порт уже используется**: Измени `listen_addr` в `service.json` или найди конфликтующий процесс с помощью `netstat -ano | findstr :9000`
- **Сервис не запускается**: Проверь логи NSSM в сконфигурированной директории логов
- **Не удается подключиться**: Убедись, что сервис запущен с помощью `.\nssm.exe status Turnable` и брандмауэр открыт
- **Инстанс не запускается**: Проверь логи инстанса в CLI клиенте

## Следующие шаги
- [Гайд настройки сервиса](SETUP_RU.md)
- [Справка по конфигурации сервера](../server/CONFIG_RU.md)
