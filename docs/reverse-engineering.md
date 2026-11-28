# btcminer (Avalon K230 «heater», fw 754184207) — восстановленная цепочка, ascset, скрытые функции

Бинарь: `ubi_app_part_a/heater/app/btcminer` (ELF64 RISC-V, 2 508 608 Б, не stripped,
пути сборки из логов: `/home/wangjunshuai/workspace/heater/k230_sdk/app_heater/cgminer/driver-avalon12.c`).
Инструмент: Ghidra 12.2 headless (snap) + собственные post-скрипты
(`re/avalon-btcminer/ghidra_scripts/`).

---

## 1. Цепочка ascset → ASIC (подтверждена кодом и upstream-исходником api.c)

```
TCP API 4028 (JSON {"command":"ascset","parameter":"<id>,<opt>,<set>"})
  │  api.c: ascset()                       @0x144c60  (обработчик; в таблице команд @0x237fb0)
  │    - param = "<asc_id>,<opt>,<set>"  (atoi до ',', потом strchr)
  │    - id → ascdevice(id) → get_devices(dev) → cgpu->drv
  ▼
cgpu->drv->set_device(cgpu, opt, set, buf)   ← «callback» = поле структуры driver
  │  драйвер: avalonnano_drv @0x236bf0, set_device = avalon12_set_device @0x293b0
  ▼
avalon12_set_device: strcmp(opt, …) по таблице команд @0x236a98
  │  loop, pdelay, frequency, led, hashpower, fan-spd, factory,
  │  reboot, softoff, softon, upgrade, worklevel, password, help
  ▼ (opt="frequency")
set_avalon_device_freq(cgpu, set, buf)        @0x2eae0   (driver-avalon12.c, строки ~0xad9..0xb28)
  │  sscanf(set, "%d:%d:%d:%d-%d-%d-%d", &f1,&f2,&f3,&freq,&modular,&miner,&asic)
  ▼
сборка кадра на стеке:  u16 magic=0x4e43 ("NC" LE), u16 crc16, затем payload
  │  payload = {u16 cmd, u16 target, u16 count, u16 len=32,
  │             u32 f1, u32 f2, u32 f3, u32 freq, u32 100, u32 pll, u64 asic_sel}
  │  pll = (0x19000000 / (f2 при broadcast | f1 при per-ASIC)) * 0x53 / 100
  │  crc16(payload) → offset 2 кадра
  ▼
memcpy(dev+0x3820, frame, 0x8c); dev[0x381e]=1   ← постановка в очередь
  ▼
polling() @0x2d140  (вызывается из avalonnano_scanhash @0x2e850)
  │  data_toast_send(frame) @0xb59a0
  ▼
uart_write(fd, frame, 12 + payload.len)        @0xbe8d0, /dev/ttyS1
  ▼
ASIC (UART-протокол Avalon: magic 0x4e43, CRC16, cmd)
```

Управляющие номера команд в кадре (payload.cmd):

| команда | cmd | данные | функция |
|---|---|---|---|
| frequency | `0x32` | 32 Б: f1,f2,f3,freq,100,pll,asic_sel | `set_avalon_device_freq` |
| hashpower (voltage) | `0x43` | u16 level (300..350) | `set_avalon_device_hash_power` |
| worklevel (Air Speed) | `0x41` | u32 level (0..2) | `set_avalon_device_worklevel`, `avalon_set_heater_level` |
| factory levelparam | `0x44?` (константа `DAT_ram_00155c58`) | 16 Б: u16(cmd|level<<8), 4×u16 VF, 2×u16, u16 | `set_avalon_device_factory` |
| factory cmd 3 | `0x70` | u16(cmd|level<<8) | `set_avalon_device_factory` |

---

## 2. Семь аргументов `%d:%d:%d:%d-%d-%d-%d`

Разбор (`sscanf` @0x2eb1e) и проверки:

| № | переменная (Ghidra) | проверка в коде | смысл |
|---|---|---|---|
| 1 | `f1` | нет | частотный параметр профиля; используется для PLL при адресной установке ASIC |
| 2 | `f2` | нет | частотный параметр профиля; используется для PLL при broadcast (asic=0) |
| 3 | `f3` | нет | передаётся в кадр как есть (второй PLL/служебный параметр) |
| 4 | `freq` | `≤ 0x4AB` (=1195) | **частота, МГц** (жёсткий предел 1195) |
| 5 | `modular` | `== 0` | модульный индекс (в этой сборке допустим только 0) |
| 6 | `miner` | `0..1`, `< byte[dev+0x381c]` | id «минера»/модуля |
| 7 | `asic` | `≤ byte[dev+0x381d]` | id ASIC; **0 = broadcast на все** |

Сохранение в структуру устройства: `dev+0x4d74=f1, +0x4d78=f2, +0x4d7c=f3, +0x4d80=freq`.
Лог-строка: `"%s-%d,m_id:%d,a_id:%d :%d:%d:%d: Update frequency to %d"` — печатает f1:f2:f3 и freq.

Практический вывод: рабочая строка для разгона —
`ascset=<id>,frequency,<f>:<f>:<f>:<freq>-0-<miner>-<asic>`, где `f` = `<freq>` (f1=f2=f3=freq),
`asic=0` — на весь модуль, `asic=1..N` — точечно. Предел по коду: freq ≤ 1195 МГц.

Сопоставление с исходниками: обработчик `ascset()` и вызов `drv->set_device(cgpu,opt,set,buf)`
1-в-1 совпадают с upstream cgminer 4.11.1 `api.c` (строки 3934 и 4119 в `upstream_api.c`);
`driver-avalon12.c` — закрытый кастом (в бинаре есть только пути/строки), восстановлен по декомпиляции.

---

## 3. Voltage

- `ascset=<id>,hashpower,<N>` → `set_avalon_device_hash_power` @0x29960:
  N — не «мВ», а уровень `300..350` (`N-300U < 0x33`). Кадр cmd `0x43`, данные u16(N).
  Логи называют это `avalon_set_voltage` («nano set voltage %d»).
- `ascset=<id>,worklevel,<lvl>` → cmd `0x41`, u32 lvl 0..2 (Air Speed Low/Medium/High).
- CLI/INI: `--avalon10-voltage 1150..1450`, `--avalon10-voltage-level 0..75`,
  `--avalon10-freq 25..800`, `--avalon10-freq-sel 0..4`, `--avalon10-core-clk-sel 0..1`.
- `set_avalonnano_voltage`: парсит `%d` (мВ), уровень = `(v - 1097) / 4`, валиден `300..350`
  ⇒ мВ ≈ `1097 + 4*level`, т.е. 2297..2497 «мВ» в шкале этой функции (шкала ASIC, не прямой mV).
- `factory`/`levelparam` — таблица VF по уровням: на уровень 14 байт (7×u16),
  формат `param,<cmd>,<level>-<vf0>-<vf1>-<vf2>-<vf3>:<x>:<y>:<z>`;
  cmd 0/1 — запись уровня, cmd 2 — чтение (`" level%d %d-%d-%d-%d:%d:%d:%d"`), cmd 3 — режим (cmd 0x70).
  Это инженерный доступ к профилям частота/напряжение, глубже чем ascset frequency.

---

## 4. Скрытые функции / настройки / режимы (подтверждённые)

### 4.1 Режимы
- **Air Speed: Low / Medium / High** = `work_level` 0/1/2 — штатно выбираются в веб
  (`cgminercfg.html` → `modeconf.cgi` → `device_mode_config_process` → `avalon_set_heater_level`
  → кадр cmd 0x41). `mode_count` приходит с устройства (`byte[dev+0x37e0]`).
- **Физические кнопки** (`button_detect`): short → перелистывание LCD-страницы,
  power_short → переключение LED, **double_click → смена workmode**,
  **midlong → AP-режим (Wi-Fi точка доступа)**, **long → factory reset**. В UI этого нет.

### 4.2 Скрытые CLI-опции (есть в бинаре, не в веб)
`--avalon10-nonce-check`, `--avalon10-nonce-mask`, `--avalon10-roll-enable`,
`--avalon10-core-clk-sel`, `--avalon10-freq-sel`, `--avalon10-polling-delay`,
`--avalon10-voltage-level`, `--avalon10-voltage`, `--avalon10-freq`.
Плюс переменные без строки help: `opt_avalon12_power_level`, `opt_avalon12_asic_otp`,
`opt_avalon12_cinfo_asic`.

### 4.3 API-команды (TCP 4028, при `api-listen`)
Стандартные + инженерные: `privileged` (в этой сборке — заглушка: только «Privileged access OK»),
`debug` (debugstate), `dbgstats` (minerdebug), `lockstats`, `lcd`, `lcdset`, `wifi`, `time`,
`setconfig` (только queue/scantime/expiry), `coin`, `asc`, `ascenable`, `asccount`, `ascset`.

### 4.4 ascset-подкоманды (инженерный интерфейс драйвера)
`loop, pdelay, frequency, led, hashpower, fan-spd, factory, reboot, softoff, softon,
upgrade, worklevel, password, help`.
`factory` принимает `param` (запись/чтение VF-таблицы уровней) и `resetfac` (factory reset).

### 4.5 Скрытые веб-эндпоинты (Mongoose, только при валидной cookie)
- `/get_minerinfo.cgi` — расширенная телеметрия (в т.ч. `MM ID`, `WORKLEVEL`, `MPO`, `ADJ`, `BAR`, `Nonce Mask`).
- `/log_nano.zip` — выгрузка логов (отдаётся `mg_http_serve_dir`).
- `/updatecglog.cgi`, `/cglog.cgi`, `/updatecgconf.cgi`, `/updateupgrade.cgi`, `/upgrade_status.cgi`, `/get_wifi_stats.cgi`, `/get_local_ssid.cgi`.
- `test.html` — забытый dev-файл (base64 с логом 2022 г., чужая IP пула); не в меню, но доступен как статика.

### 4.6 OTP / DNA
`otp_device_read`, `otp_dna_init`, `otp_copy_dna`; строки `DNA:%s`, `g_mm_dna`.
Чтение OTP/серийников; `--avalon10-...` (переменная `opt_avalon12_asic_otp`) — инженерный доступ,
в UI не выведен.

---

## 5. Как разогнать (по убыванию доступности)

1. **Веб-режимы (уже есть)**: Air Speed High = work_level 2. Это меняет внутренний профиль ASIC,
   не частоту напрямую; самый безопасный шаг.
2. **CLI/INI (нужен доступ к ФС/rcS)**: `--avalon10-freq <25..800>` и
   `--avalon10-voltage <1150..1450>` в строке запуска btcminer / в cgminer.ini.
   Применяется после рестарта.
3. **API ascset (нужен включённый `api-listen`)**: `ascset=<id>,frequency,<f>:<f>:<f>:<freq>-0-0-0`,
   `ascset=<id>,hashpower,<300..350>`, `ascset=<id>,worklevel,<0..2>`.
   Предел по коду 1195 МГц; temperature/cutoff-защиты остаются в драйвере.
4. **factory levelparam (инженерный, опасно)**: перезапись VF-таблицы уровней
   (`ascset=<id>,factory,param,<cmd>,<level>-<vf0>-<vf1>-<vf2>-<vf3>:<x>:<y>:<z>`).
   Меняет профили, которые потом выбираются режимом Air Speed.

Риски: питание/охлаждение; при перегреве драйвер сбрасывает ASIC (thermal cutoff),
`worklevel`/`hashpower` меняют потребление; factory-команды могут «залочить» профили
(есть отдельный `resetfac` для сброса).

---

## 6. Встройка в веб — варианты

Установлено: CGI-роуты жёстко зашиты в бинарь (mongoose + `http_post_cgi_handler`),
эндпоинта для частоты/напряжения нет; `cgconf.cgi` принимает только pool/worker/passwd,
`modeconf.cgi` — только `mode` (0..2).

- **Вариант A (без патча бинаря, минимальный)**: включить `api-listen` в `/data/usrcon/cgminer.ini`,
  а управление сделать внешним (n8n/bot/gateway — у нас уже есть платформа) или отдельной
  страницей на другом хосте; на самом устройстве добавить только *отображение* (HTML правится
  в `/mnt/heater/www/html/` — файлы на ФС, не в бинаре).
- **Вариант B (полноценный, с патчем)**: добавить в `http_post_cgi_handler` роут
  `/overclock.cgi` (например, вписать обработчик в свободный участок и прописать ветку сравнения),
  который читает поля `freq`, `volt`, `mode` и вызывает `set_avalon_device_freq`/`hash_power`.
  Это RISC-V-патч кода: нужен патчер (адреса/кодкейв) + проверка прошивочной подписи при апдейте.
- **Вариант C (компромисс)**: оставить веб как есть, но добавить «ползунки» в существующий
  `modeconf.cgi`-поток расширением параметров (mode=0..2 уже работает) — например, скрытые
  уровни в диапазоне mode_count, если прошивка ASIC их поддерживает.

Приоритет: A (быстро, безопасно) → C (если хватит режимов) → B (только с бэкапом и тестовым ASIC).
