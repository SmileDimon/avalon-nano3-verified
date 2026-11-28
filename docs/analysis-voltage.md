# Разбор путей ЧАСТОТЫ (PLL) и НАПРЯЖЕНИЯ в кастомном cgminer для Avalon K230 «heater»

**Бинарь:** `firmware/swu_contents/app_extracted/754184207/ubi_app_part_a/heater/app/btcminer`
ELF64 RISC-V (rv64imafdc_zfh_xtheadc), cgminer **4.11.1**, не stripped, есть `.symtab` (5353 символа), DWARF только от glibc (`start.S`, `abi-note.c`) — структур драйвера в DWARF нет.
**Кастомный код:** `driver-avalon12.c` (путь вшит в zlog: `/home/wangjunshuai/workspace/heater/k230_sdk/app_heater/cgminer/driver-avalon12.c`), драйвер называется `avalonnano` / `AVANANO`.
**Метод:** Ghidra 12.2 headless, свой проект `state/ghidra_projects/volt_re` (проект `avalon_btcminer` не трогался), скрипт [scripts/VoltDump.java](scripts/VoltDump.java). Все дампы — в [dumps/](dumps/).
**Обозначения доказательств:** `[A 0x…]` — адрес в бинаре; `[D файл:строка]` — дамп; `[ASM 0x…]` — строка дизассемблера; **[ВЫВОД]** — моя интерпретация (не прямое чтение кода).

---

## 0. TL;DR (что важно для разгона)

1. **Частота** задаётся одной командой `0x32`, в payload — **четыре значения частоты в МГц** (`freq[4]`), затем константа `100`, затем **32-битный PLL-регистр**, вычисленный из `freq[1]` (broadcast) или `freq[0]` (адресация конкретного ASIC). Жёсткий предел в коде — **1195 МГц** (литерал `0x4AB`, а не переменная).
2. **Реальный клок задаёт именно PLL-регистр**, а он считается только из `v1`/`v2`. Поэтому без понимания прошивки безопасное правило: **все четыре значения ставить одинаковыми**. Если поднять только `v4` (то, что печатается в логе как «Update frequency to %d») — PLL не изменится и разгона не будет; если поднять `v3`/`v4` при старом PLL — получите рассогласование «заявленных» и реальных частот домена.
3. **Напряжение/«hash power»** — команда `0x43`, 16-битное значение **300…350** (0 = «power off», но пакет при 0 **не отправляется**, только лог). Это единственный «аналоговый» регулятор, реально доступный с хоста.
4. **Опции `--avalon12-freq`, `--avalon12-voltage`, `--avalon12-voltage-level` — мёртвые**: они пишут в `opt_avalon12_freq[4]` / `opt_avalon12_voltage_level`, но **ни одна функция драйвера эти переменные не читает** (проверено grep'ом декомпиляции по всем «avalon/detect/config/init/stats/scanhash/polling/toast/api/mode» функциям). Реально работают только `ascset`-команды.
5. **Транспорт:** UART `/dev/ttyS1`, 115200 8N1, кадр `'C''N'` + crc16 + `u32 cmd` + `u16 target` + `u16 len` + `len` байт payload; буфер кадра в структуре устройства — 140 байт (`0x8C`), в UART уходит `12+len`.
6. **Термозащита:** после детекта драйвер ставит target temp = **90 °C** и крутит вентилятор PID-ом (100 °C → максимум, <50 °C → минимум). `--cutoff-temp` (95 °C) в этом драйвере, похоже, **не работает**: `api_add_temp()` не вызывается, т.е. `cgpu->temp` не обновляется.
7. **Баги, влияющие на разгон:** у команды `0x43` CRC считается по 10 байтам, а `len=0x20` (модуль ждёт CRC по `len+8`) → пакет может отбраковываться; `worklevel` не сохраняется в syscfg; при занятом слоте кадра `frequency`/`hashpower` возвращают ошибку, а `worklevel` — молча «OK».

---

## 1. Путь команды: API → драйвер

`ascset` — **upstream**-функция api.c, в бинаре `[A 0x144c60]` (1020 байт), декомпиляция `[D dumps/dump1.txt:2]`. Логика 1:1 с `upstream_api.c:3934`: разбор `param` вида `<id>,<opt>[,<set>]`, `ascdevice(id)` → `get_devices(dev)` → `drv->set_device(cgpu, opt, set, buf)` (`upstream_api.c:3978-3981`). Если возвращён non-NULL — печатается текст ошибки, иначе `MSG_ASCSETOK`.

Диспетчер драйвера: `avalon12_set_device [A 0x293b0]` (`[D dumps/dump3.txt:2]`), таблица `device_cmds @ 0x236a98` — 13 записей по 24 байта `{char *name; handler; int need_arg}`:

| # | имя | обработчик | # | имя | обработчик |
|---|-----|------------|---|-----|------------|
| 0 | `loop` | `set_avalon_device_loop 0x29120` | 7 | `reboot` | `set_avalon_device_reboot 0x298b0` |
| 1 | `pdelay` | `set_avalon_device_pdelay 0x28fa0` | 8 | `softoff` | `set_avalon_device_softoff 0x28f90` |
| 2 | `frequency` | `set_avalon_device_freq 0x2eae0` | 9 | `softon` | `set_avalon_device_softon 0x29950` |
| 3 | `led` | `set_avalon_device_led 0x291a0` | 10 | `upgrade` | `set_avalon_device_upgrade 0x307b0` |
| 4 | `hashpower` | `set_avalon_device_hash_power 0x29960` | 11 | `worklevel` | `set_avalon_device_worklevel 0x2b9a0` |
| 5 | `fan-spd` | `set_avalon_device_fan_spd 0x290d0` | 12 | `password` | `set_avalon10_device_password 0x29540` |
| 6 | `factory` | `set_avalon_device_factory 0x2cc40` | 13 | `help` | `set_avalon_device_help 0x29070` |

`help` склеивает эти же имена (`[D dumps/dump3.txt:225]`). Практические формы вызова:

```
ascset,0,help
ascset,0,frequency,1000:1000:1000:1000-0-0-0
ascset,0,hashpower,320
ascset,0,worklevel,set,1          # "worklevel,<cmd>,<level>"  (%[^,],%d)
ascset,0,worklevel,get
ascset,0,factory,param,0,1-900-900-900-900:65:1200:0
ascset,0,factory,param,2,1        # чтение VF-строки уровня 1
ascset,0,factory,resetfac
ascset,0,pdelay,100
```

---

## 2. Транспорт: как кадр реально уходит

### 2.1. UART

* `uart_init [A 0xbe590]`: `open("/dev/ttyS1", 0x102 /*O_RDWR|O_NOCTTY*/)`; termios: `c_cflag = 0x8B0` (CS8|CREAD|CLOCAL, `&~0x40` — без CSTOPB), скорость **B115200** (`cfsetispeed(...,0x1002)` — `0x1002` это `B115200` в asm-generic/termbits), raw-режим (`cfmakeraw`), `tcsetattr` ([D dumps/batch1.txt:356]).
* `uart_write [A 0xbe8d0]` → `write(g_uart_fd, buf, len)`; `uart_read [A 0xbe8b0]` → `read()`.
* Инициализация и приёмный поток создаются в `create_transfer [A 0xb59e0]` ← `create_dev_monitor`.

### 2.2. Формат кадра

Заголовок 12 байт + payload:

| offset | size | поле | примечание |
|---|---|---|---|
| 0 | u16 | magic `0x4E43` | байты `'C','N'` (как `AVA7_H1/H2` в upstream avalon7) |
| 2 | u16 | `crc16` | CRC-16/CCITT (poly 0x1021, init 0) по байтам `[4 .. 4+len)` |
| 4 | u32 | `cmd` | **low16 = опкод, high16 = индекс ASIC** (только для `0x32`) |
| 8 | u16 | `target` | «счётчик адресатов»: `1` = broadcast на модуль |
| 10 | u16 | `len` | длина payload; приёмник отвергает `len > 0x80` |
| 12 | `len` | payload | максимум 128 байт |

Доказательство (сборка кадра в `set_avalon_device_freq`, `[ASM 0x2ec7e-0x2ecac]`):

```
lbu  a4,-0x7e4(s3)      ; target = dev[0x381c]
sh   a5,0x60(sp)        ; magic 0x4E43  (lui 5; addi -0x1bd)
sh   a4,0x68(sp)        ; target  (offset 8)
c.swsp a5,0x64(sp)      ; cmd u32 = 0x32 (offset 4)
sh   a5,0x6a(sp)        ; len = 0x20 (offset 10)
c.addi4spn a0,sp,0x64   ; &cmd
li   a1,0x28            ; 40 = 4+2+2+32
jal  crc16
sh   a0,0x62(sp)        ; crc (offset 2)
```

Ветка per-ASIC (`[ASM 0x2ee5c-0x2ee9c]`) дополнительно делает
`sh s5,0x66(sp)` — **high16 поля cmd = (asic_id-1)**, `mulw a5,a5,a4` — `target = asic_cnt * miner_cnt & 0xFF`.

### 2.3. Буфер кадра, флаг и фактическая отправка

* `memcpy(dev+0x3820, frame, 0x8C)` + `dev[0x381E]=1` — «кадр положен в слот отправки» (0x8C = 140 = `sizeof(struct{...data[128]})`).
* Отправляет **не** сеттер, а `avalonnano_scanhash [A 0x2e850]` (`[D dumps/batch2.txt:360]`):

```c
if (*(char *)(dev + 0x381e) != '\0') {      // есть неотправленный кадр
    data_toast_send(dev + 0x3820);
    *(char *)(dev + 0x381e) = 0;
}
```

* `data_toast_send [A 0xb59a0]` (`[D dumps/batch2.txt:2]`):

```c
uart_write(frame, *(uint16_t *)(frame + 10) + 0xc);   // 12 + len
```

  Т.е. **140-байтный memcpy — это только копирование структуры в очередь; на провод уходит ровно `12+len`** (для `0x32` — 44 байта).
* Приём: `data_toast_recv_thread [A 0xb55a0]` (`[D dumps/batch2.txt:126]`): кольцевой поиск `'C','N'`, проверка `len <= 0x80`, `crc16(&frame[4], len+8)`, запись 140-байтной записи в ring из 5 слотов; `data_toast_receive` копирует 140 байт в буфер вызывающего.
* Ожидание свободного слота в сеттерах: `for (i=5; i; i--) { if (!flag) send; cgsleep_ms(1000); }` → **таймаут 5 с**; при таймауте `0x32`/`0x43` возвращают ошибку (`"set hash freq failed!!"` / `"set hash voltage failed!!"`), а `worklevel` — молча `0`.

### 2.4. Протокол (опкоды, восстановлено по всем `data_toast_send`)

| опкод | направление | payload | смысл |
|---|---|---|---|
| `0x10` | host→module | 4 B (0) | `AVANANO_P_DETECT` |
| `0x11` | module→host | — | ACK детекта (info: DNA/VER/max level) |
| `0x12` | host→module | 17 B | `SYNC` (эхо серийника/версии) |
| `0x13` | module→host | — | ACK SYNC |
| `0x15` | module→host | — | `INFO_RES` |
| `0x20/0x21` | host→module | 32/16 B | job_id / stratum job_id |
| `0x22/0x23/0x24` | host→module | 128/32/32 B | coinbase / merkles / header |
| `0x25` | host→module | 32 B | заголовок задания (`[0x155c38]`) |
| `0x26` / `0x31` | host→module | 0 B | stratum finish / set finish |
| **`0x32`** | host→module | 32 B | **SET PLL / FREQ** (см. §3) |
| `0x33` | host→module | 4 B | POLLING (пинг, `opt_avalonnano_polling_delay` = 100 мс) |
| **`0x41`** | host→module | 4 B | **SET WORK LEVEL** (0…2) |
| **`0x43`** | host→module | 2 B (len=0x20) | **SET VOLTAGE / HASH POWER** |
| **`0x70`** | host→module | 16 B | **LEVELPARAM (VF-таблица)** |
| `0x50…0x71` | module→host | — | статусы/нонсы (диспетчеризация в `polling` через jump-table `[ASM 0x2d1f0-0x2d1f6]`) |

Тип ответа = первый байт `cmd` (offset +4) принятого кадра (сравнения с `0x11`, `0x13`, `0x15`, `0x50…0x71` в `polling`/`detect_modules`).

---

## 3. Семь аргументов `%d:%d:%d:%d-%d-%d-%d` — точная семантика

`set_avalon_device_freq [A 0x2eae0]` (1968 B), `[D dumps/dump1.txt:107]`, дизасм `[dumps/asm_freq.txt]`.
Разбор: `sscanf(set,"%d:%d:%d:%d-%d-%d-%d", &v1,&v2,&v3,&v4,&v5,&v6,&v7)`.

### 3.1. Таблица аргументов

| # | имя в отчёте | смысл | диапазон в коде | где хранится / куда идёт |
|---|---|---|---|---|
| 1 | `v1` = `freq[0]` | частота, МГц (домен/группа 0) | **не проверяется** (любое `int`, в пакет уходит как u32) | `dev+0x4D74`, payload `data[0..3]`; **источник PLL в per-ASIC ветке** |
| 2 | `v2` = `freq[1]` | частота, МГц (домен/группа 1) | **не проверяется** | `dev+0x4D78`, `data[4..7]`; **источник PLL в broadcast ветке** |
| 3 | `v3` = `freq[2]` | частота, МГц (домен/группа 2) | **не проверяется** | `dev+0x4D7C`, `data[8..11]`; на PLL не влияет |
| 4 | `v4` = `freq[3]` | частота, МГц — **именно её печатает лог** «Update frequency to %d» и «freq:%d» | **единственная проверяемая: `v4 <= 0x4AB (1195)`** | `dev+0x4D80`, `data[12..15]`; на PLL не влияет |
| 5 | `v5` = modular | индекс модуля (платы) | **обязан быть 0** | только валидация; в пакет не идёт |
| 6 | `v6` = miner id | индекс «майнера»/модуля: `0` = broadcast, `1(+)=` конкретный | `0…1`; при `dev[0x3761]!=0` дополнительно `v6 <= dev[0x381C]` | выбирает ветку кода; в пакет прямо не идёт |
| 7 | `v7` = asic id | индекс ASIC: `0` = broadcast на все, `1(+)=` конкретный | `0…dev[0x381D]` | `cmd.hi16 = v7-1`, `data[28..31] = v7-1`, `target = asic_cnt*module_cnt` |

Валидации и тексты ошибок (`[D dumps/dump1.txt:175-205]`):
`"Invalid value passed to set_avalon12_device_freq"` (v4>1195), `"Invalid modular index …"` (v5≠0, лог `invalid modular index: %d, valid range 0-%d`), `"Invalid miner id …"` (v6>1), `"Invalid asic id …"` (v7>dev[0x381D]), `"Invalid miner index …"` (v6>dev[0x381C]).
Если модуль не обнаружен (`dev[0x3761]==0`) — вся логика пропускается и возвращается `"set hash freq failed!!"`.

**Важно:** проверяется только `v4` (`[ASM 0x2eb28] li a4,0x4ab`), остальные три значения не валидируются вообще — они попадают в пакет как `u32` и (для `v2`/`v1`) напрямую в делитель PLL. Отсюда практические грабли: `v2 = 0` в broadcast-ветке подменяется на 1 и `u*83` переполняет 32 бита; отрицательные/огромные значения дают мусорный PLL. Ставьте все четыре одинаковыми и в разумных пределах.

**Доказательство, что это 4 частоты (а не, скажем, частоты+напряжения):**
1. Пакет кладёт их подряд как 4×u32: `data[0..3]=v1, [4..7]=v2, [8..11]=v3, [12..15]=v4` (`[D dumps/dump1.txt:250-270]`).
2. Логи: `"%s-%d,m_id:%d,a_id:%d :%d:%d:%d: Update frequency to %d"` — печатаются `v1,v2,v3` как группа `:%d:%d:%d:` и `v4` как «частота, на которую обновили» (`[D dumps/dump1.txt:450]`); `"%d-%d: avalon10 set freq miner %d-%d, freq:%d"` печатает `dev+0x4D80` (=v4) как `freq` (`[D dumps/dump1.txt:375]`).
3. Опция `--avalon12-freq` принимает **до 4 значений через `:`** и пишет их в **`int opt_avalon12_freq[4]` (16 байт, инициализировано `1195,1195,1195,1195`)** — `[A 0x236ce8]`, `readelf -s` даёт размер 16, `[D dumps/batch3.txt:1110]` (`set_avalonnano_freq`), каждое значение проверяется `<= 0x4AB`.
4. Ветка «miner_id != 0» берёт **max(v1,v2)** для PLL (`[ASM 0x2ed0c-0x2ed1c]`: `bgeu`/выбор максимума из `dev+0x4D74` и `dev+0x4D78`) — это имеет смысл только если это частоты разных доменов и общий PLL должен покрывать старшую.

### 3.2. Полный расклад payload команды `0x32`

| offset | size | значение | как формируется |
|---|---|---|---|
| 0 | 4 | `v1` | аргумент |
| 4 | 4 | `v2` | аргумент |
| 8 | 4 | `v3` | аргумент |
| 12 | 4 | `v4` | аргумент |
| 16 | 4 | **`100`** | константа `li a5,0x64` (0x64) — фиксированный таймаут/период, в отличие от avalon7 здесь не вычисляется |
| 20 | 4 | **`pll`** | `pll = (0x19000000 / f) * 0x53 / 100`, где `f` = `v2` (broadcast) / `v1` (per-ASIC) / `max(v1,v2)` (ветка miner≠0) |
| 24 | 4 | `0` | всегда 0 (`sd zero,0x84(sp)`) |
| 28 | 4 | `0xFF` **или** `asic_id-1` | `0xFF` = broadcast на все ASIC; иначе индекс чипа |

Заголовок и CRC для этой команды: `cmd=0x32`, `target=1` (broadcast) либо `asic_cnt*module_cnt & 0xFF` (per-ASIC), `len=0x20`, `crc16` по 40 байтам (`cmd..data[31]`) — у неё, в отличие от `0x43`, `len` и CRC согласованы.

### 3.3. Четыре ветки и why PLL считается по-разному

Код размножается на 4 ветки: `{v6==0 | v6!=0} × {v7==0 | v7!=0}`. PLL-источник:

| ветка | условия | источник `f` для PLL | cmd / target / data[28] |
|---|---|---|---|
| A | `v6==0`, `v7==0` (broadcast) | **`v2`** (`uStack_dc`), при 0 → 1 | `0x32` / `1` / `0xFF` |
| B | `v6==0`, `v7!=0` (per-ASIC) | **`v1`** (`uStack_e0`) | `0x32 \| (v7-1)<<16` / `asic*mod` / `v7-1` |
| C | `v6!=0`, `v7==0` | **`max(v1,v2)`** (перечитывает `dev+0x4D74/0x4D78`) | как A |
| D | `v6!=0`, `v7!=0` | **`v1`** (перечитывает `dev+0x4D74`) | как B |

Доказательства: `[ASM 0x2ec3a]`, `[ASM 0x2ed3c]`, `[ASM 0x2ee26]`, `[ASM 0x2ef26]` — четыре `lui …,0x19000`; ветка C — `[ASM 0x2ed0c-0x2ed40]`.

**[ВЫВОД]** Почему так:
* `v1…v4` — это частоты четырёх групп/доменов, которые ASIC получает «как есть» (`data[0..15]`), а **PLL-регистр — один общий** (базовый клок чипа/цепочки). Поэтому корректная логика — считать PLL от **максимума** (что вендор и сделал в ветке C).
* В основных ветках A/B стоят **разные** элементы (`v2` для broadcast, `v1` для одиночного ASIC) — это, судя по всему, историческое расхождение/недоделка: корректно оно только при `v1 == v2`.
* Практический вывод: **никогда не задавайте разные v1/v2** (и вообще разные v1…v4). Тогда все четыре формулы дают один и тот же PLL, и поведение предсказуемо. Если поднять только `v4` (как логично сделать по логу) — **PLL не изменится**, чип останется на прежней реальной частоте.

---

## 4. Напряжение, VF-таблица, worklevel: полная карта

### 4.1. Сводная таблица команд

| `ascset` | опция/переменная | параметр | диапазон | пакет (cmd/target/len/data) | что делает ASIC/модуль |
|---|---|---|---|---|---|
| `frequency,<f1>:<f2>:<f3>:<f4>-<mod>-<mid>-<aid>` | `opt_avalon12_freq[4]` (`[A 0x236ce8]`, dead), дефолт `1195×4` | 4×МГц + 3 индекса | `v4 ≤ 1195`; `v5==0`; `v6≤1`; `v7≤asic_cnt` | `0x32` / `1` или `asic*mod` / `0x20` / `u32 v1..v4, 100, pll, 0, 0xFF\|aid-1` | задаёт частоты доменов и PLL-регистр (реальный клок) |
| `hashpower,<n>` | — | 16-бит «hash power» уровень | `300…350` (проверка `n-300 < 0x33`); `0` = лог «Power off hash now …», **пакет не шлётся** | `0x43` / `1` / `0x20` (фактически CRC по 10 B) / `u16 n` + нули | уставка напряжения/мощности ядра (лог-тег `avalon_set_voltage`, `"nano set voltage %d"`) |
| `--avalon12-voltage <mV>` | `opt_avalon12_voltage_level` (`[A 0x236cf8]`, dead) | мВ | `level=(mV-1097)/4`; допустимо `level 300…350` ⇔ **mV 2297…2497** | не применяется (переменная никем не читается) | — |
| `--avalon12-voltage-level <n>` | та же переменная (dead) | число | без проверки диапазона | не применяется | — |
| `worklevel,set,<0..2>` | `sysconfig[0xB11]` (default **1**, `[A 0x2370a8+0xB11]`) | уровень | `0…2`; плюс гейт `dev[0x64A2]!=0` («ADJ»), иначе отказ `"current level %d is caling,Don't permit switch level"` | `0x41` / `1` / **`0x04`** / `u32 level` (CRC по 12 B) | переключает рабочий уровень (одна из 3 VF-строк) |
| `worklevel,get` | `sysconfig[0xB11]` | — | — | нет | возвращает `"worklevel %d"` (в ascset печатается как ошибка) |
| `factory,param,<cmd>,<level>-<vf0>-<vf1>-<vf2>-<vf3>:<t>:<p>:<x>` | кэш в `dev_super+0xFC` (строки по 14 B) и `dev+0x64A4` (3×7 u16) | VF-строка уровня | `cmd 0/1` = запись, `cmd 2` = чтение; `level ≤ dev[0x37E0]` (max level из детекта) | `0x70` / `1` / **`0x10`** / `u16{cmd,level}`, 4×u16 vf, u16 temper, u16 pout, u16 x | программирует VF-таблицу уровня (V/F-кривая) |
| `factory,resetfac` | `dev_super+0x160 = 1` | — | — | нет | сброс factory-настроек |

### 4.2. Детали по каждой

**`hashpower` (`set_avalon_device_hash_power [A 0x29960]`, `[D dumps/dump2.txt:232]`)**

```c
sscanf(set,"%d",&n);
if (n == 0) { log "Power off hash now ..."; return 0; }      // пакета НЕТ
if ((unsigned)(n-300) < 0x33) {                              // 300..350
    memset(data,0,0x80);
    *(uint16_t*)data = n;
    frame = {magic 0x4E43, crc=..., cmd=0x43, target=1, len=0x20};
    crc16(&cmd, 10);                    // <-- только 10 байт !
    // ждём свободный слот (5×1 с), memcpy в dev+0x3820, dev[0x381E]=1
}
else return "Invalid volt values";
```

* **Баг:** `len=0x20`, а CRC посчитан по `10` байтам. Приёмник (`data_toast_recv_thread`) считает CRC по `len+8 = 0x28` байтам. Значит либо прошивка модуля для `0x43` не проверяет CRC, либо команда тихо отбраковывается. На железе это надо проверить первым делом (см. §6).
* `300…350` — не «ватты» в явном виде и не уровень VF: в коде он идёт как **16-битный код уставки** и в логах называется и `voltage` (`avalon_set_voltage`, `"nano set voltage %d"`), и `power of hash`. Единицы определяются прошивкой модуля; на хосте — просто код 300…350.
* Соответствие с опцией: `--avalon12-voltage <mV>` → `level=(mV-1097)/4`, валидны `level 300…350` ⇒ **2297…2497 mV** (если считать, что код — это `(mV-1097)/4`).

**`factory` / levelparam (`set_avalon_device_factory [A 0x2cc40]`, 1258 B, `[D dumps/dump2.txt:2]`)**

* Разбор: `sscanf(set,"%[^,],%u,%u-%hu-%hu-%hu-%hu:%hu:%hu:%hu", name, &cmd, &level, &a,&b,&c,&d, &e,&f,&g)`; `name` должен быть `"param"` (иначе `"resetfac"`, иначе `"factory unknown argument"`).
* Пакет: `cmd=0x70`, `target=1`, `len=0x10`, payload 16 B:
  `[0..1] = cmd | (level<<8)`, `[2..9] = a,b,c,d (4×u16, "vf")`, `[10..11]=e (temper)`, `[12..13]=f (pout)`, `[14..15]=g`.
* Ветки: `cmd<2` → запись; `cmd==2` → чтение строки уровня из кэша `dev_super+0xFC + level*0xE` (7×u16) и форматирование `" level%d %d-%d-%d-%d:%d:%d:%d"` в reply-буфер.
* Ограничение: `level ≤ dev[0x37E0]` — «max level», приходящий от модуля при детекте (`log "max level:%d"`).
* В структуре устройства есть **3 строки по 7 u16** `dev+0x64A4` — их печатает `api_stats` как `ATA0/ATA1/ATA2` в формате `%d-%d-%d-%d:%d:%d:%d` (`[D dumps/batch3.txt:888]`). Это и есть кэш VF-строк для рабочего уровня 0/1/2 — согласуется с `worklevel 0…2` и `syscfg_set_work_level(<3)`.
* **[ВЫВОД]** Семантика 7 полей VF-строки: 4 значения V/F (по доменам, как и 4 частоты) + `temper` (целевая температура/точка) + `pout` (мощность) + 1 резерв/флаг. Точные единицы VF (`мВ`?) определяются прошивкой модуля — в хосте они не масштабируются.
* Ещё один баг: reply чтения (`cmd=2`) возвращается как `NULL`-успех, поэтому текст `" level…"` **не доходит до пользователя через ascset** (печатается только `ASC set OK`).

**`worklevel` (`set_avalon_device_worklevel [A 0x2b9a0]`, `[D dumps/dump3.txt:141]`)**

```c
sscanf(set,"%[^,],%d",what,&lvl);
if (strcmp(what,"get")==0) { snprintf(buf,"worklevel %d", sysconfig[0xB11]); return 0; }
if (strcmp(what,"set")==0 && lvl < 3) {
    if (dev[0x64A2] == 0) return "current level %d is caling,Don't permit switch level";
    frame = {cmd 0x41, target 1, len 4, data u32=lvl};
    wait slot (5×1s) → memcpy dev+0x3820, flag=1;  // при таймауте — МОЛЧА return 0
}
else return "worklevel unknown argument";
```

* `dev[0x64A2]` = «ADJ» (печатается в api_stats как `ADJ[%d]`); при `0` переключение уровня **запрещено**.
* Значение **не пишется** в syscfg (это делает кто-то другой — web/`syscfg_set_work_level`, у которой в бинаре нет ни одного вызывающего). Т.е. `ascset worklevel` меняет только «сейчас», а после ре-детекта/перезагрузки вернётся `sysconfig[0xB11]`.
* Дефолт syscfg: `work_level = 1` (`syscfg_default+0xB11`).
* В `detect_modules` уровень выбирается так: `lvl = 1; if (syscfg_work_level() < dev[0x37E0]) lvl = syscfg_work_level();` и сразу отправляется `0x41` (`log "DO SET WORK LEVEL TO SLAVE: %d"`). Т.е. **после каждого детекта модуль получает уровень из syscfg** (или 1).

### 4.3. Что делает `avalon_set_heater_level` (`[A 0x2f6b0]`)

`device_mode_config_process` (web/UI «уровень обогрева») шлёт **ту же команду `0x41`** с `u32` — т.е. «heater level» и «work level» — один и тот же регулятор с точки зрения модуля.

---

## 5. PLL: формула, допустимые частоты, риски

### 5.1. Формула (точно по коду)

```c
uint32_t f   = (v7 == 0) ? v2 : v1;        // ветка v6==0
uint32_t u   = 0x19000000 / (f ? f : 1);   // divuw, 32-бит
uint32_t pll = (u * 0x53) / 100;           // mulw/divuw, 32-бит, 0x53=83
```

* `0x19000000 = 419 430 400 = 25 × 2²⁴` — код «25 МГц опора × 24-битная дробная часть делителя».
* `0x53/100 = 0.83 ≈ 5/6 = 0.8333` — фиксированная поправка (≈1/1.2). Эквивалентно `pll ≈ 348 127 232 / f`, т.е. **эффективная опора ≈ 20.75…20.83 МГц**, а не 25 МГц.
* `pll` **обратно пропорционален** частоте: чем больше частота — тем меньше регистр.
* Из-за приближения `0.83` вместо `5/6` реальная частота получается на **≈0.4 % выше** запрошенной (систематическая ошибка вендора).

### 5.2. Таблица (f → PLL-регистр)

| f, МГц | u = 0x19000000/f | pll (dec) | pll (hex) | 0x19000000/pll |
|---:|---:|---:|---|---:|
| 24 | 17 476 266 | 14 505 300 | `0x00DD5554` | 28.9 |
| 100 | 4 194 304 | 3 481 272 | `0x00351EB8` | 120.5 |
| 200 | 2 097 152 | 1 740 636 | `0x001A8F5C` | 241.0 |
| 300 | 1 398 101 | 1 160 423 | `0x0011B4E7` | 361.5 |
| 400 | 1 048 576 | 870 318 | `0x000D47AE` | 481.9 |
| 500 | 838 860 | 696 253 | `0x000A9FBD` | 602.4 |
| 600 | 699 050 | 580 211 | `0x0008DA73` | 722.9 |
| 700 | 599 186 | 497 324 | `0x000796AC` | 843.4 |
| 800 | 524 288 | 435 159 | `0x0006A3D7` | 963.9 |
| 900 | 466 033 | 386 807 | `0x0005E6F7` | 1084.3 |
| 1000 | 419 430 | 348 126 | `0x00054FDE` | 1204.8 |
| 1100 | 381 300 | 316 479 | `0x0004D43F` | 1325.3 |
| 1195 (**cap**) | 350 987 | 291 319 | `0x000471F7` | 1439.8 |
| 1400 (недостижимо) | 299 593 | 248 662 | `0x0003CB56` | 1686.8 |

### 5.3. Почему cap = 1195 и какие есть ограничения

* `1195 = 0x4AB` — **литерал** в проверке: `[ASM 0x2eb28] li a4,0x4ab` (в `set_avalon_device_freq`), плюс тот же предел в парсере `--avalon12-freq` (`[ASM 0x2f366/0x2f386/0x2f39e/0x2f3ba/0x2f3d8]`). Это же значение — дефолт `opt_avalon12_freq[4] = {1195,1195,1195,1195}`. Т.е. 1195 — «заводской максимум A12» по версии вендора; **поднять его можно только патчем кода** (ни опция, ни syscfg его не меняют).
* **Шага нет**: принимается любое целое `0…1195`. Квантование — только через PLL (`floor` дважды). Для плавности лучше держать шаг ≥1 МГц, но реально шаг PLL ≈ 1/LSB.
* **Ловушки:**
  * `f = 0` разрешён (проверка только `>1195`); в PLL подставляется `1` → `u*83` переполняет 32 бита (`419430400*83 > 2³²`) → мусорный регистр. Не ставить 0.
  * При `f < 9` `u*83` тоже переполняется. Разумный минимум — 24 МГц (как в upstream `AVA7_DEFAULT_FREQUENCY_MIN 24`).
  * Реальная частота = PLL, а «заявленные» `v1…v4` попадают в чип отдельно. Несогласованные значения = неопределённое поведение.
  * `memcpy`+флаг: если слот занят >5 с — команда не применяется.

---

## 6. Безопасные диапазоны и рекомендации

### 6.1. Что реально управляет нагревом/частотой

| параметр | доступ | диапазон | риск |
|---|---|---|---|
| частота (`0x32`) | `ascset,0,frequency,…` | `v4`: 0…1195 (жёстко); `v1..v3` не проверяются | рост тока/температуры, HW-ошибки, «залипание» PLL при кривых v1/v2 |
| `hashpower` / voltage (`0x43`) | `ascset,0,hashpower,N` | 300…350 | питание/тепло; возможен отбраковкой из-за CRC-бага |
| worklevel (`0x41`) | `ascset,0,worklevel,set,N` | 0…2 | переключение VF-строки; требует `ADJ!=0`; не сохраняется |
| VF-таблица (`0x70`) | `ascset,0,factory,param,…` | 3 уровня × 7 u16 | **не трогать без дампа исходных значений** — можно получить несовместимую V/F-кривую и thermal runaway |
| вентилятор | PID автоматически | 0…100 % | цель 90 °C, максимум при ≥100 °C |

### 6.2. Температуры (факты из кода)

* `g_target_temp [A 0x236f5c]` default **65**, но `detect_modules` вызывает `set_target_temp(90)` (`0x5A`) сразу после детекта и пишет `90` в `dev+0x6484` (`[D dumps/batch2.txt:487]`).
* `set_target_temp [A 0xb5d90]`: валидны `50…100 °C` (`param-0x32 < 0x33`), иначе `-1`.
* `fan_pid_control [A 0xb5bb0]` (`[D dumps/batch2.txt:1045]`): при `temp ≥ 100.0` (`0x42C80000`) — вентилятор на 100 % (`0x3FF`); при `temp < 50.0` (`0x42480000`) — минимум (`0x100`); иначе PID к `g_target_temp` (гейны 2.0 и 35.0).
* `get_miner_temp_avg [A 0x2f500]` — среднее по ASIC-ам (float, клампится снизу `-273.0`, `0xC3888000`), вызывается из `misc_thread` каждые 100 циклов и кладётся в `g_dev_super+0x68` (именно это читает PID).
* `misc_thread` также снимает `get_temp_in()` (ADC0) и `get_temp_out()` (ADC1) → `g_dev_super+0x62/0x64`; в api_stats печатаются как `Temp[]`/`OTemp[]`, плюс `TMax`, `TAvg`, `TarT`.
* `opt_cutofftemp [A 0x153f34] = 95` (`--cutoff-temp`, upstream) — **в этом драйвере не применяется**: `api_add_temp()` в `avalonnano_api_stats` не вызывается, `cgpu->temp` не обновляется, а строка `"Device reached thermal cutoff"` встречается только в таблице сообщений. **[ВЫВОД]** Штатный cgminer-cutoff, скорее всего, для этого устройства не срабатывает — рассчитывать на него нельзя.

### 6.3. Рекомендации (пошагово)

**Перед любыми изменениями**
1. Снять текущее состояние: `ascset,0,help`, `ascset,0,worklevel,get`, api-stats (`Vo[]`, `PLL0[]`, `SF0[]`, `WORKLEVEL`, `TarT`, `TAvg`, `TMax`, `DHW`), в логах — `max level:%d`, `AVANANO_P_DETECT ack`.
2. Зафиксировать исходную VF-таблицу, если планируете её менять: `ascset,0,factory,param,2,0/1/2` **не вернёт текст через ascset** (баг), поэтому снимайте значения из api-stats (`ATA0/ATA1/ATA2`) или из логов/веб-UI до изменений. Без бэкапа VF не трогать.
3. Убедиться, что модуль «жив»: если `dev[0x3761]==0` (был detach после 30 неудачных пингов, `dev+0x643C > 0x1D`), `frequency` вернёт `"set hash freq failed!!"`, а `worklevel` сделает вид, что всё ок.

**Частота**
4. Первый безопасный шаг — **не выше текущей рабочей**; повышать по **+25 МГц**, все 4 значения одинаковыми:
   `ascset,0,frequency,<F>:<F>:<F>:<F>-0-0-0`.
5. После каждого шага: 5–10 минут работы, контролировать `DHW` (рост hardware errors), `TMax/TAvg`, `GHSavg` (если хешрейт падает при росте частоты — это признак недостаточного напряжения/перегрева). HW-ошибки >~1 % — шаг назад.
6. Потолок по коду — **1195 МГц**; для «heater» с пассивным/тихим охлаждением реалистичный безопасный коридор ниже (ориентир — не более +5…10 % от штатной, пока температура держится <90 °C). Превышение 1195 невозможно без патча бинаря; патчить не рекомендую: PLL/ток не проверяются ничем.
7. Помните: **`v4` не влияет на PLL**. Если хотите реального роста — меняйте `v1` и `v2` (и держите `v3=v4=` им же).

**Напряжение / hash power**
8. Менять по одному шагу в пределах **300…350**: `ascset,0,hashpower,<N>`. Меньше — холоднее и стабильнее на низкой частоте, больше — запас для высокой.
9. Проверить, что команда доходит (CRC-баг §4.2): после смены посмотреть `Vo[]` в api-stats/логе `Setting power of hash: %d` и убедиться, что значение изменилось; если нет — команда отбраковывается модулем (тогда единственный путь — factory/levelparam или веб-UI).
10. `hashpower,0` **не выключает** хеширование (только пишет в лог «Power off hash now …»). Не использовать как «аварийный стоп».

**Worklevel**
11. `0…2`; текущее значение — `sysconfig[0xB11]` (default 1). Переключение разрешено только когда `dev[0x64A2] != 0` (ADJ), иначе отказ `"current level %d is caling…"`.
12. `ascset worklevel` **не сохраняется** в syscfg — после ре-детекта/перезагрузки вернётся сохранённый уровень. Для постоянного изменения нужен веб/`syscfg_set_work_level`.

**Аварийные признаки / откат**
13. Температура ≥100 °C (вентилятор уже на 100 %) или рост `DHW` — немедленно вернуть частоту/напряжение на исходные.
14. Если модуль «залип» на странной частоте — `ascset,0,frequency,<штатная>:…` повторно; при занятом слоте подождать ≥5 с; при detach — дождаться ре-детекта (он выставит `0x41` из syscfg, частоту — нет: **частоту после ре-детекта драйвер не восстанавливает**, `dev+0x4D68` инициализируется в `0x71`=113 МГц только как поле структуры).
15. Не трогать `factory,param,0/1` без бэкапа VF и понимания единиц: это единственный путь необратимо испортить V/F-кривую.

---

## 7. Сопоставление с upstream cgminer

| что | вердикт | доказательство / ссылка |
|---|---|---|
| `api.c` (`ascset`, `drv->set_device`, `MSG_ASCSET*`) | **upstream 4.11.1 без изменений** | локальная копия [upstream_api.c:3934](../upstream_api.c#L3934) (`ascset`), `:3978-3981` (`drv->set_device`), `:616` (`MSG_ASCNOSET`), `:4119` (регистрация `"ascset"`); в бинаре `ascset @ 0x144c60` и строка `"ASC %d does not support ascset" @ 0x233708` |
| `crc16` | upstream `crc.c` (CRC-16/CCITT, poly 0x1021, init 0, побитно) | `crc16 @ 0x14d820` ([D dumps/dump1.txt:725]) — та же схема, что в avalon7/avalon-miner |
| протокол модуля | **кастомный A12/AvalonNano-MM**: 12-байтный заголовок `'CN' + crc + u32 cmd + u16 target + u16 len` | в upstream avalon7 заголовок 40 байт: `head[2], type, opt, idx, cnt, data[32], crc[2]` (`driver-avalon7.h`, `struct avalon7_pkg`), а CRC считается только по `data[32]`. Наш формат — следующий (A10/A12 MM) с `target/len` |
| «4 частоты» | наследие avalon7: `opt_avalon7_freq[AVA7_DEFAULT_PLL_CNT]` (6 значений, `AVA7_DEFAULT_FREQUENCY_0..5`), `set_avalon7_freq` парсит `f0:f1:…` через `:` | [driver-avalon7.c:331](https://github.com/ckolivas/cgminer/blob/master/driver-avalon7.c#L331), `driver-avalon7.h` (`AVA7_DEFAULT_PLL_CNT 6`, `AVA7_FREQUENCY_MAX 1404`, `AVA7_DEFAULT_FREQUENCY_MIN 24`) |
| пакет SET_PLL | avalon7: `data[0..PLL_CNT*4)` = PLL-коды (`api_get_cpm`), затем 2 поля **таймаутов**: `(0x2000000/max_freq)*40/4` и `0x2000000/max_freq*98/100` | [driver-avalon7.c:1716-1755](https://github.com/ckolivas/cgminer/blob/master/driver-avalon7.c#L1716) — в нашем драйвере вместо таймаутов стоят **`100`** и **PLL-регистр**, т.е. вендор заменил семантику полей |
| 3 частоты/ASIC, per-ASIC префикс `%d-` | avalon-miner: `set_avalonm_device_freq` разбирает `asic_index-` + `f1:f2:f3`; `avalonm_set_freq` шлёт 3 PLL-кода и `send_pkg.opt = asic_index` (0 = all) | [driver-avalon-miner.c](https://raw.githubusercontent.com/ckolivas/cgminer/879a7a56a2a50edbd45aac0580daf48ffc374438/driver-avalon-miner.c) (`set_avalonm_device_freq`, `avalonm_set_freq`, `avalonm_set_voltage`, `encode_voltage`) |
| voltage: уровень ↔ код | avalon7: `encode_voltage()` = `0x8000 \| (volt-MIN)/STEP`, `convert_voltage_level()` = `MIN + level*STEP`, уровни `0…15`; avalon-miner: `encode_voltage()` = `((0x59-(v-5000)/125)&0xff)<<1\|1` | `driver-avalon7.c` (`encode_voltage`, `convert_voltage_level`), `driver-avalon-miner.c` (`encode_voltage`/`decode_voltage`). Наш аналог — `level=(mV-1097)/4`, диапазон `300…350`, без обратного преобразования |
| `--avalon10-*` опции + строки help | от avalon10-драйвера, вшиты как «мертвые» опции | строки `--avalon10-freq/…voltage-level` @ `0x142cb8…0x142f08`; `opt_avalon12_freq`/`_voltage_level` нигде не читаются |
| `opt_cutofftemp`, `"*Dev Thermal Cutoff"`, `"Device reached thermal cutoff"` | upstream cgminer.c | строки @ `0x232a68`, `0x232db0`; `opt_cutofftemp` @ `0x153f34` = 95 (из-за `-fmerge-all-constants` попал в `.rodata`) |
| `driver-avalon12.c` | **публично не найден** (поиск по `AVANANO_P_SYNC`, `avalonnano`, `driver-avalon12.c` не дал исходников). Ближайшие публичные предки — `driver-avalon7.c` и `driver-avalon-miner.c` (ckolivas/cgminer), api.c — точное совпадение | ссылки: [api.c](https://github.com/ckolivas/cgminer/blob/master/api.c), [driver-avalon7.c](https://github.com/ckolivas/cgminer/blob/master/driver-avalon7.c), [driver-avalon7.h](https://github.com/ckolivas/cgminer/blob/master/driver-avalon7.h), [driver-avalon-miner.c](https://github.com/ckolivas/cgminer/blob/879a7a56a2a50edbd45aac0580daf48ffc374438/driver-avalon-miner.c) |

**Что именно кастомно в `driver-avalon12.c`:**
новая транспортная прослойка (`data_toast_*` на UART `/dev/ttyS1` вместо USB/I2C), 12-байтный MM-заголовок с `cmd/target/len`, набор опкодов `0x10…0x71`, 140-байтный слот кадра + флаг `0x381E` + отложенная отправка в `scanhash`, «hash power»/levelparam/worklevel, 3×7 u16 ATA-таблица, `get_miner_temp_avg`, `syscfg`-интеграция, мёртвые `--avalon12-*`.

---

## 8. Приложение: карта ключевых адресов

### Драйвер/команды
| адрес | символ | заметка |
|---|---|---|
| `0x144c60` | `ascset` | upstream api.c |
| `0x293b0` | `avalon12_set_device` | диспетчер |
| `0x236a98` | `device_cmds` | 13×24 B |
| `0x2eae0` | `set_avalon_device_freq` | 1968 B, 4 ветки |
| `0x29960` | `set_avalon_device_hash_power` | `0x43` |
| `0x2b9a0` | `set_avalon_device_worklevel` | `0x41` |
| `0x2cc40` | `set_avalon_device_factory` | `0x70` |
| `0x2f2b0/0x2f400/0x2f470/0x2f4b0` | `set_avalonnano_freq` / `set_avalonnano_voltage` / `set_avalon12_voltage_level` / `set_avalon12_asic_otp` | опции (мертвы, кроме otp) |
| `0x2ade0 / 0x2d140 / 0x2e850 / 0x2a220 / 0x2baf0` | `detect_modules` / `polling` / `avalonnano_scanhash` / `avalonnano_sswork_update` / `avalonnano_api_stats` | |
| `0x2f500 / 0xb5d90 / 0xb5db0 / 0xb5bb0 / 0xb5f10` | `get_miner_temp_avg` / `set_target_temp` / `get_target_temp` / `fan_pid_control` / `misc_thread` | |

### Транспорт/платформа
| адрес | символ |
|---|---|
| `0xb59a0 / 0xb5890 / 0xb55a0 / 0xb59e0` | `data_toast_send` / `data_toast_receive` / `data_toast_recv_thread` / `create_transfer` |
| `0xbe590 / 0xbe8d0 / 0xbe8b0 / 0x237bc8` | `uart_init` / `uart_write` / `uart_read` / `g_uart_fd` |
| `0xbd3b0 / 0xbd350 / 0xbd360 / 0x64e058 / 0x2370a8` | `syscfg_get` / `syscfg_work_level` / `syscfg_set_work_level` / `sysconfig` / `syscfg_default` |
| `0x14d820` | `crc16` |

### Данные
| адрес | значение |
|---|---|
| `0x236ce8` | `opt_avalon12_freq[4]` = 1195×4 (16 B) |
| `0x236cf8` | `opt_avalon12_voltage_level` = −1 (никем не читается) |
| `0x236cfc` | `opt_avalon12_asic_otp` = −1 |
| `0x236be8` | `opt_avalon12_power_level` = 1 (зеркало уровня для UI) |
| `0x236d10 / 0x236d00 / 0x236d04 / 0x236d08 / 0x236d0c` | `freq_sel=3`, `core_clk_sel=1`, `roll_enable=1`, `nonce_check=1`, `nonce_mask=0x19` |
| `0x236f5c / 0x236f58 / 0x236f54` | `g_target_temp=65` / `g_fan_duty=100` / `g_opt_fan_fixed_duty=−1` |
| `0x153f34` | `opt_cutofftemp = 95` |
| `0x2370a8+0xB11` | `syscfg.work_level = 1` |
| `0x155c28/0x155c38/0x155c40/0x155c58` | шаблоны заголовков: `0x27/len16`, `0x25/len32`, `0x12/len17`, `0x70/len16` |

### Поля `avalon12_dev` (база = `cgpu->device_data`, `*(cgpu+0x28)`)
`+0x3761` — модуль обнаружен (гейт `frequency`); `+0x3762` — запрос сброса; `+0x3768` — время последнего stratum; `+0x3778/+0x3784/+0x378D/+0x37BF/+0x37CF` — id/serial/версии; `+0x37E0` — **max level** (VF); `+0x37E1` — `mm_status`; `+0x37E8` — `TA` (total asics); `+0x381C` — число модулей (после детекта 1); `+0x381D` — **число ASIC в модуле**; `+0x381E` — кадр ждёт отправки; `+0x3820` — кадр (140 B); `+0x38C0` — блок статистики модуля (0x1E0 B); `+0x3AA0` — `−273` (сентинел температуры); `+0x4D68` — u32 = 113 (пишется один раз в `detect_modules`; в проанализированных функциях драйвера не читается — вероятно, стартовая/дефолтная частота); `+0x4D74..0x4D80` — `freq[4]`; `+0x5504` — `Vo` (репортируемое напряжение); `+0x5510` — массив PLL; `+0x643C` — счётчик неудачных пингов (>0x1D → detach); `+0x643E..0x644A` — `PS[7]`; `+0x6484` — target temp (90); `+0x64A0..0x64A3` — флаги `?/MPO/ADJ/BAR`; `+0x64A4` — **ATA 3×7 u16** (VF-строки уровней 0..2).

---

## 9. Что осталось непроверенным (ограничения)

1. **Точные единицы `hashpower 300…350` и полей VF** (`temper`/`pout`/`v1..v4`) — определяются прошивкой модуля (в бинаре хоста их нет). Проверять на железе: снять `Vo[]`/`ATA`/`PS[]` до и после шага.
2. **CRC-баг `0x43`** (10 vs `len+8`) — принимает ли модуль такую команду, проверяется только на устройстве (я его не трогал, сеть/устройство не использовались).
3. **Диспетчер ответов `0x50…0x71`** реализован через jump-table внутри `polling` (`[ASM 0x2d1e8-0x2d1f6]`), Ghidra не восстановила тела обработчиков; поэтому разбор полей телеметрии (temp/PLL/Vo) в этом отчёте не детализирован.
4. Не проверял, действительно ли `--cutoff-temp` не срабатывает: вывод сделан по отсутствию `api_add_temp` и по тому, что `opt_cutofftemp` нигде не читается/не пишется в коде (`.rodata` из-за `-fmerge-all-constants`).

---

### Как воспроизвести

```bash
WS=dev-ops/analizer/bot; SNAP=/snap/ghidra/current
export SNAP JAVA_HOME=$SNAP/usr/lib/jvm/java-25-openjdk-amd64 \
       SNAP_USER_DATA=$WS/state/snapdata SNAP_USER_COMMON=$WS/state/snapdata \
       XDG_RUNTIME_DIR=$WS/state/runtime HOME=$WS/state/home PATH=$JAVA_HOME/bin:$PATH \
       _JAVA_OPTIONS="-Duser.home=$WS/state/home -Djava.io.tmpdir=$WS/state/tmp"
V=$WS/re/avalon-btcminer/voltage
$SNAP/ghidra/support/analyzeHeadless $WS/state/ghidra_projects volt_re \
  -process btcminer -noanalysis -scriptPath $V/scripts \
  -postScript VoltDump.java $V/dumps/out.txt funcs $V/dumps/funcs_batch1.txt
```

Режимы скрипта: `funcs <file>`, `list <regex>`, `str <regex>`, `scalar <hex,…>`, `disasm <addr> <n>`, `faddr <addr>`, `dataref <addr>`, `table <addr> <n>`, `grepdec <regex> <name-regex>`.
Дампы: `batch1..3.txt` (декомпиляция), `asm_freq.txt`/`asm_polling.txt` (дизасм), `grep_offsets.txt`/`grep_opts.txt`/`grep_4d6.txt` (grep по декомпиляции), `scalar1/2.txt`, `refs*.txt`, `str1.txt`.
