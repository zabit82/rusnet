# rusnet

Russian ip range for split-tunnel

from https://www.ip2location.com/free/visitor-blocker

## Файлы репозитория

- `rusnet.txt` — список российских IPv4 CIDR-подсетей (по одной на строку).
- `rusnet.json` — готовый список в формате AmneziaVPN Split Tunneling JSON.
- `split/` — разбитые части списка (`rusnet_aa`, `rusnet_ab`).
- `amnezia_sites.py` — CLI-утилита на Python для конвертации списков CIDR в AmneziaVPN JSON и валидации JSON-файлов.

## Требования

- Python 3.10+ (используется только стандартная библиотека, внешние зависимости не нужны).

## Конвертация CIDR в JSON (`convert`)

Преобразует текстовый файл с IPv4 CIDR/IP-адресами в JSON-массив вида:

```json
[
    {
        "hostname": "192.168.0.0/16",
        "ip": "",
        "ips": []
    }
]
```

Пустые строки, комментарии `#` и `//`, а также inline-комментарии (`# ...` в конце строки) игнорируются. Одиночные IPv4-адреса автоматически преобразуются в `/32`.

### Примеры команд

```bash
# Запись в rusnet.json (по умолчанию используется имя входного файла с расширением .json)
python3 amnezia_sites.py convert rusnet.txt

# Указание выходного файла вручную
python3 amnezia_sites.py convert rusnet.txt -o out.json

# Нормализация CIDR, объединение подсетей и пропуск некорректных строк
python3 amnezia_sites.py convert input.txt -o out.json --normalize --collapse --skip-invalid

# Чтение из stdin и вывод компактного JSON в stdout
cat rusnet.txt | python3 amnezia_sites.py convert - --compact
```

### Флаги `convert`

| Флаг | Описание |
| --- | --- |
| `input` | Путь к текстовому файлу со списком CIDR или `-` для чтения из stdin. |
| `-o`, `--output` | Путь к выходному JSON-файлу или `-` для вывода в stdout (по умолчанию `<input>.json`, а для stdin — stdout). |
| `--normalize` | Разрешает ненулевые host-биты в CIDR и приводит адрес к адресу сети (`strict=False`). |
| `--dedupe` | Удаляет дубликаты CIDR с сохранением исходного порядка. |
| `--collapse` | Объединяет пересекающиеся и смежные подсети (включает дедупликацию и сортировку). |
| `--skip-invalid` | Пропускает некорректные строки и выводит предупреждения в stderr вместо ошибки. |
| `--compact` | Записывает компактный JSON без отступов вместо форматирования с отступом 4 пробела. |

## Валидация AmneziaVPN JSON (`validate`)

Проверяет файл на соответствие формату списков split-tunneling для AmneziaVPN:

- корневой элемент — JSON-массив объектов с допустимыми ключами `hostname`, `ip`, `ips`;
- `hostname` — обязательная непустая строка: доменное имя (включая IDN), IPv4-адрес или IPv4 CIDR; отклоняются URL (`://`), wildcard (`*`), порты (`:`), пробелы и IPv6;
- `ip` — строка (пустая `""`, IPv4-адрес или IPv4 CIDR);
- `ips` — массив непустых строк с IPv4-адресами или IPv4 CIDR;
- предупреждения выдаются при неканонических CIDR (с host-битами), дубликатах `hostname` или записей внутри `ips`, отсутствии необязательных полей `ip`/`ips`, неизвестных ключах и пустом массиве.

### Примеры команд

```bash
# Обычная проверка
python3 amnezia_sites.py validate rusnet.json

# Строгий режим (любое предупреждение считается ошибкой)
python3 amnezia_sites.py validate rusnet.json --strict

# Показать все ошибки и предупреждения без ограничения (по умолчанию не более 50)
python3 amnezia_sites.py validate rusnet.json --max-errors 0

# Проверка JSON из stdin
cat rusnet.json | python3 amnezia_sites.py validate -
```

### Коды возврата `validate`

- `0` — файл валиден (и без предупреждений в режиме `--strict`).
- `1` — найдены ошибки валидации (или предупреждения при `--strict`).
- `2` — ошибка чтения файла или аргументов CLI.

