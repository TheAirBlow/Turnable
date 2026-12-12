# Гайд по настройке сервера Turnable &nbsp;·&nbsp; [🇬🇧 EN](SETUP.md)
## Быстрый старт
Напоминаем, что Turnable - это утилита для туннелирования, тебе всё равно нужен VPN или proxy клиент. Рекомендуем [WireGuard](https://www.wireguard.com/quickstart/).

## Гайды для конкретной платформы
- [Настройка на Windows](WINDOWS_RU.md)
- [Настройка на Linux](LINUX_RU.md)

### 1. Сгенерируй ключи
```bash
./turnable config keygen
```

Ты получишь вывод вроде:
```
priv_key=whH/S/GPFJ37zGv8n...
pub_key=BWEx0ygunbFJFCrIN...
```

### 2. Создай конфиг сервера
Создай файл `config.json`. Интерактивный мастер делает то же самое и сам записывает файл:
```bash
./turnable config bootstrap
```
```json
{
  "servers": {
    "main": {
      "platforms": {
        "vk-turn": {
          "platform": "vk",
          "vk": {
            "type": "turn"
          },
          "turn": {
            "peers": 10
          },
          "public": true
        }
      },
      "pub_key": "BWEx0ygunbFJFCrIN...",
      "priv_key": "whH/S/GPFJ37zGv8n...",
      "listen_addr": "0.0.0.0:56000",
      "gateway": "203.0.113.45",
      "provider": "provider_main",
      "cloak": "srtp",
      "public": true
    }
  },
  "providers": {
    "provider_main": {
      "type": "raw",
      "routes": {
        "https": {
          "target": "127.0.0.1:443",
          "socket": "tcp",
          "name": "HTTPS сервер"
        }
      },
      "users": {
        "550e8400-e29b-41d4-a716-446655440000": {
          "routes": {
            "allowed": ["https"]
          }
        }
      }
    }
  }
}
```

Это рекомендуемая настройка: VK Teams или VK, маскировка `srtp` и 10-20 пиров на сессию. Используй VK Teams, если не хочешь аккаунт VK. Каждый из двух TURN серверов VK разрешает 10 соединений на IP, поэтому 20 пиров - потолок.

Сгенерируй UUID на [uuidgenerator.net](https://www.uuidgenerator.net/).

### 3. Запусти сервер
```bash
./turnable server
```

Доступные флаги:
```
-c, --config string   путь к JSON конфигу сервера (по умолчанию "config.json")
-V, --verbose         включить подробное debug логирование
```

### 4. Сгенерируй конфигурации для клиентов
Создай конфиг для каждого пользователя:
```bash
./turnable config generate <user-uuid> [route-id1 route-id2 ...]
```

Флаги:
```
-c, --config string   путь к JSON конфигу сервера (по умолчанию "config.json")
-s, --server string   включить только этот сервер (можно повторять)
-j, --json            вывести конфиг в формате JSON
```

Сгенерированный URL или JSON - это всё, что нужно отправить пользователю.

## Подробная конфигурация
Для подробной информации о параметрах конфигурации сервера смотри [справку по конфигурации сервера](CONFIG_RU.md).