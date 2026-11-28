# Как повторить исследование

Здесь описано, откуда взялись утверждения в этой документации и как проверить их
самостоятельно.

## 1. Что нужно

- Ubuntu/Debian с `python3`, `netcat` (`nc`) — для живых команд.
- **Ghidra 12.x** с поддержкой RISC-V — для дизассемблера (headless тоже
  подходит). Понадобится JDK 21+.
- Образ прошивки Nano 3 (`.img`/`.swu`) или доступ к устройству по SSH, чтобы
  вытащить бинарь `heater/app/btcminer`.
- Майнер в локальной сети (для проверки команд), доступ к API 4028.
- По желанию — лабораторный БП/мультиметр для работ по питанию.

## 2. Прошивка и бинарь

Исследование делалось на образе K230 «heater» и на живом устройстве
(прошивка `24071801_42c628d`). Бинарь — `ubi_app_part_a/heater/app/btcminer`,
ELF64 **RISC-V** (rv64imafdc), cgminer 4.11.1, **не stripped**, есть `.symtab`
(5353 символа), DWARF только от glibc — структур драйвера в нём нет.

Как достать бинарь:

```bash
# если есть образ прошивки: распаковать / смонтировать ubi-раздел
# (в наших образах путь: ubi_app_part_a/heater/app/btcminer)
file btcminer
readelf -h btcminer | head
```

Адреса в `docs/reverse-engineering.md` и `docs/analysis-*.md` привязаны к
**конкретной сборке** `754184207`. На другой прошивке адреса сместятся —
символы и строки помогут найти эквивалентные функции через Ghidra/строки.

## 3. Ghidra

1. Создать проект, импортировать `btcminer` (автоопределение RISC-V).
2. Запустить анализ (Analysis → Auto Analyze, по умолчанию).
3. Скрипты из [`scripts/`](../scripts/):
   - `DecompileByFile.java` — декомпиляция функций по списку адресов;
   - `DumpAnalysis.java` — дамп строк/импортов/таблиц;
   - `FindOperands.java` — поиск констант/обращений по операндам.
4. Headless:

```bash
$GHIDRA/support/analyzeHeadless /tmp/ghidra_project Avalon \
  -import btcminer \
  -postScript DumpAnalysis.java \
  -scriptPath scripts/
```

5. Ключевые места для сверки: таблица команд `device_cmds @ 0x236a98`,
   `avalon12_set_device @ 0x293b0`, `set_avalon_device_freq @ 0x2eae0`,
   `set_avalon_device_hash_power @ 0x29960`, `set_avalon_device_factory @ 0x2cc40`,
   `ascset() @ 0x144c60`, `uart_write @ 0xbe8d0`.

Подробные карты адресов и доказательства — в
[docs/analysis-voltage.md](analysis-voltage.md) и
[docs/reverse-engineering.md](reverse-engineering.md).

## 4. Живая проверка команд

Все практические команды проверялись на реальном майнере:

```bash
export AVALON_IP=192.168.1.100
python3 scripts/miner.py status
python3 scripts/miner.py ascset "0,help"
python3 scripts/miner.py ascset "0,worklevel,get"
python3 scripts/miner.py ascset "0,factory,param,2,2"      # чтение VF High
python3 scripts/miner.py ascset "0,frequency,608:608:608:608-0-0-0"
python3 scripts/monitor.py --minutes 10 --interval 15
```

Правила: менять по одному параметру, после каждого — телеметрия 5–10 минут,
сравнивать `MHS av`/шары, `TMax`, `PS[5]`, `Hardware Errors`. Любое отклонение —
откат (частоты — стоковыми числами, VF — из бэкапа).

## 5. Что именно подтверждено

См. таблицу в [README](../README.md) и разделы:

- [01-api.md](01-api.md) — команды и форматы;
- [02-overclock.md](02-overclock.md) — частоты/PLL и результат 608 МГц;
- [03-voltage-vf.md](03-voltage-vf.md) — `hashpower`, VF, `pout`;
- [07-what-was-wrong.md](07-what-was-wrong.md) — что из старых советов не работает.

## 6. Ограничения

- Разные версии прошивки: имена/адреса меняются, проверяйте на своей.
- Поведение «буста» зависит от температуры, БП и экземпляра устройства.
- Железные модификации (обход PD) в этом репозитории **не проверены** —
  см. предупреждения в [04-power.md](04-power.md).
