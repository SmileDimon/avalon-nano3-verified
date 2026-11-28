# Avalon Nano 3 (K230 «heater») — проверенные находки

Практическое руководство по **runtime-управлению** майнером Avalon Nano 3
(платформа Kendryte K230, прошивка `24071801_42c628d`, cgminer 4.11.1):
телеметрия, режимы, разгон частотой, напряжение/VF-таблица, питание и дашборд.

Всё, что описано как «проверено», проверено на живой машине командами TCP API
4028 и сличением с дизассемблером `btcminer`. **Прошивка не патчится**:
изменения — только runtime-команды через штатный API; после перезагрузки
частота сбрасывается.

Документация написана заново после перепроверки. Старая версия проекта
(`avalon-nano3-overclock`) содержала методы, которые **не работают** — что именно
и почему, разобрано в [docs/07-what-was-wrong.md](docs/07-what-was-wrong.md).

---

## Что внутри

| Документ | О чём |
|---|---|
| [docs/01-api.md](docs/01-api.md) | API 4028: команды, формат `ascset`, ответы |
| [docs/02-overclock.md](docs/02-overclock.md) | разгон частотой: как работает, шаги, замеры, откат |
| [docs/03-voltage-vf.md](docs/03-voltage-vf.md) | `hashpower`, VF-таблица, `factory`, лимит мощности |
| [docs/04-power.md](docs/04-power.md) | **питание**: PD 140 Вт, БП 240–400 Вт, обход PD / DC-джек |
| [docs/05-dashboard.md](docs/05-dashboard.md) | Best Share на дашборде без патча прошивки |
| [docs/06-reproduce.md](docs/06-reproduce.md) | как повторить исследование (дамп, Ghidra, скрипты) |
| [docs/07-what-was-wrong.md](docs/07-what-was-wrong.md) | что было неверно в старой версии |
| [docs/reverse-engineering.md](docs/reverse-engineering.md) | восстановленная цепочка вызовов, скрытые функции |
| [docs/analysis-voltage.md](docs/analysis-voltage.md) | глубокий разбор PLL/напряжения по дизассемблеру |
| [docs/analysis-web.md](docs/analysis-web.md) | веб-слой, CGI, авторизация, варианты встраивания |

Скрипты: [`scripts/miner.py`](scripts/miner.py) (чтение статуса и команды),
[`scripts/monitor.py`](scripts/monitor.py) (телеметрия в CSV + предупреждения),
[`dashboard/`](dashboard/) (sidecar для Best Share). Примеры замеров —
[`data/oc-608.csv`](data/oc-608.csv).

---

## TL;DR — что подтверждено

- API 4028 открыт **без пароля** и без авторизации; команды — одна JSON-строка:
  `{"command":"...","parameter":"..."}` + `\n`.
- Управление АСИК — только через `ascset`:
  ```
  {"command":"ascset","parameter":"0,frequency,608:608:608:608-0-0-0"}
  {"command":"ascset","parameter":"0,hashpower,325"}
  {"command":"ascset","parameter":"0,worklevel,set,2"}
  ```
- Сток High: **~4 TH/s при ~125–129 Вт** (`SF0 568/588/608`, `MPO=125`).
- Устойчиво: **608 МГц, ~127 Вт**; выше — кратковременный буст 5–8 TH/s и
  сброс лимитом мощности. Жёсткий предел частоты в коде — **1195 МГц**.
- `factory`-команда позволяет читать/писать VF-таблицу уровней (частота/напряжение/
  `pout`/`temper`). Запись `cmd 1` **стирает уровень** — только `cmd 0`, только
  после бэкапа.
- CLI-опции `--avalon10-freq`, `--avalon10-voltage*` в этой сборке **мёртвые**
  (переменные никто не читает). Работают только `ascset`-команды.
- `privileged`-команда из старой документации — **заглушка**: отвечает
  `Privileged access OK`, но ничего не выполняет.
- Питание: штатный адаптер — **USB-C PD, до 140 Вт (28 В × 5 А)**, фактическая
  нагрузка ~127 Вт. Подробности и варианты апгрейда — [docs/04-power.md](docs/04-power.md).

---

## Быстрый старт

Нужен майнер в той же сети и `python3` (netcat не обязателен).

```bash
export AVALON_IP=192.168.1.100          # адрес вашего майнера

python3 scripts/miner.py status          # телеметрия (read-only)
python3 scripts/miner.py ascset "0,help" # список подкоманд ascset
python3 scripts/miner.py ascset "0,frequency,608:608:608:608-0-0-0"
python3 scripts/monitor.py --minutes 30 --interval 15
```

Тот же запрос вручную:

```bash
printf '%s\n' '{"command":"summary"}' | nc -w 3 "$AVALON_IP" 4028
```

Подробнее: [docs/01-api.md](docs/01-api.md), разгон: [docs/02-overclock.md](docs/02-overclock.md).

---

## Важно

- Порт 4028 без пароля: кто угодно в LAN может менять частоты/ребутить майнер.
  Закрывайте фаерволом на роутере или отдельным VLAN.
- Разгон — вне гарантии. Следите за `TMax` (≤ 86 °C), `PS[5]` (≤ 130 Вт до
  модификации питания) и ростом `Hardware Errors`.
- Не трогайте `factory,param,1,...` и не подавайте нештатное питание без
  проверки входного напряжения платы.
- Авторы не несут ответственности за испорченное оборудование.

## Структура

```
README.md
docs/                  документация (см. таблицу выше)
scripts/               miner.py, monitor.py, Ghidra-скрипты
dashboard/             sidecar-агент Best Share + патч HTML
data/                  примеры логов замеров
```

## Лицензия

MIT — см. [LICENSE](LICENSE). Часть сведений получена реверс-инжинирингом
прошивки; названия и торговые марки принадлежат Canaan Creative.

## Донаты

Если материал помог — можно поддержать проект (те же адреса, что и в прежней
версии): BTC, ETH/ERC-20, BNB/USDT (BEP-20), XRP, SOL, TON, TRX —
[подробности в DONATE.md](DONATE.md).
