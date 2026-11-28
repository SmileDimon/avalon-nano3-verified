# API 4028 — проверенный справочник

Майнер слушает TCP **4028**, принимает одну JSON-строку на запрос
(можно с `\n`, можно без — читает до конца JSON) и отвечает JSON.
Авторизации нет: **порт открыт для всей LAN**.

```bash
export AVALON_IP=192.168.1.100
printf '%s\n' '{"command":"version"}' | nc -w 3 "$AVALON_IP" 4028
# {"VERSION":[{"PROD":"Avalonnano","MODEL":"nano3","VERSION":"24071801_42c628d",...}]}
```

Ответы — объект с массивом, например `{"STATS":[{...}]}`, `{"DEVS":[{...}]}`,
`{"SUMMARY":[{...}]}`. Ошибки — `{"STATUS":[{"Code":N,"Msg":"..."}]}`.

## 1. Только чтение (безопасно)

| Команда | Что даёт |
|---|---|
| `{"command":"version"}` | прошивка, модель, API |
| `{"command":"summary"}` | хешрейт, accepted/rejected, **Best Share**, elapsed |
| `{"command":"devs"}` | MHS 5s/1m/av, HW-ошибки, температуры, accepted |
| `{"command":"stats"}` | вся телеметрия: `MM ID0` (Temp/TMax/TarT/Fan/Vo/PS/PLL0/SF0/ATA0..2/WORKLEVEL/MPO/ADJ/PVT_T0/PVT_V0), пулы |
| `{"command":"estats"}` | расширенная статистика |
| `{"command":"devdetails"}` | драйвер/модель |
| `{"command":"asccount"}` | число ASC (чипов) |
| `{"command":"ascset","parameter":"0,help"}` | список подкоманд `ascset` |
| `{"command":"ascset","parameter":"0,worklevel,get"}` | текущий Air Speed (0/1/2) |
| `{"command":"ascset","parameter":"0,factory,param,2,<level>"}` | **прочитать** VF-строку уровня |

Полезные поля в `stats` → `MM ID0`:

```
WORKLEVEL[2]  MPO[125]  ADJ[1]
TMax[79]  TAvg[76]  TarT[90]  Fan1[630]  FanR[25%]  Vo[0]  PS[0 0 0 4 2763 126 342]
PVT_T0[76 77 ...]   PVT_V0[330 324 ...]   MW0[...]
SF0[100 568 588 608]  PLL0[...]  ATA0[60-80-300-100:293:313:333]  ...
```

| Поле | Смысл |
|---|---|
| `WORKLEVEL` | Air Speed: 0 Low / 1 Medium / 2 High |
| `SF0[100 f1 f2 f3]` | активные частоты (МГц): базовая и ступени +20/+40 |
| `MPO` | лимит мощности, Вт (60/90/125 по уровням) |
| `TMax/TAvg/TarT` | макс/средняя/целевая температура, °C |
| `PS[5]` | фактическая мощность, Вт (`PS[0 0 0 4 2763 126 342]` → 126 Вт) |
| `PVT_T0/PVT_V0` | температуры/напряжения по 10 цепочкам |
| `ATA0..2` | кэш VF-строк уровней |
| `ADJ` | разрешение на смену уровня (должно быть 1) |

## 2. `ascset` — инженерный интерфейс драйвера

Параметр: `<id>,<подкоманда>[,<аргументы>]`, `id = 0`.

| Параметр | Что делает |
|---|---|
| `0,worklevel,get` / `0,worklevel,set,<0..2>` | Air Speed: 0 Low / 1 Medium / 2 High |
| `0,frequency,<f>:<f>:<f>:<freq>-0-<miner>-<asic>` | задать частоты (runtime) |
| `0,hashpower,<300..350>` | уровень напряжения («avalon_set_voltage») |
| `0,factory,param,2,<level>` | прочитать VF-строку уровня |
| `0,factory,param,0,<level>-<vf0>-<vf1>-<vf2>-<vf3>:<temper>:<pout>:<x>` | записать VF-строку |
| `0,factory,resetfac` | сброс factory-настроек |
| `0,reboot` / `0,softoff` / `0,softon` | перезагрузка / выключение / включение |
| `0,fan-spd,<...>` | скорость вентилятора (не проверялось) |
| `0,loop`, `0,pdelay`, `0,led`, `0,password`, `0,upgrade` | инженерные/служебные |

Проверка и примеры:

```bash
# прочитать VF-строку уровня 2
printf '%s\n' '{"command":"ascset","parameter":"0,factory,param,2,2"}' | nc -w 3 "$AVALON_IP" 4028

# поставить 608 МГц на все ступени
printf '%s\n' '{"command":"ascset","parameter":"0,frequency,608:608:608:608-0-0-0"}' | nc -w 3 "$AVALON_IP" 4028
```

Формат `frequency` подробно разобран в [02-overclock.md](02-overclock.md),
`factory`/VF — в [03-voltage-vf.md](03-voltage-vf.md).

## 3. Что НЕ работает (проверено)

- `{"command":"privileged","arg":"ascset=..."}` — в этой сборке это **заглушка**
  (`Privileged access OK`), никакого выполнения нет.
- `--avalon10-freq`, `--avalon10-voltage`, `--avalon10-voltage-level` в cmdline —
  переменные пишутся, но драйвер их не читает (мёртвые опции).
- `factory,param,1,...` — **стирает уровень** (чтение после неё отдаёт
  `0-0-0-0:0:0:0`). Запись — только `cmd 0`.
- `setconfig` меняет только `queue/scantime/expiry`; частоту/напряжение через
  него не задать.

## 4. Безопасность

- Порт 4028 не имеет авторизации: закройте его фаерволом роутера или VLAN.
- API отвечает даже при выключенном хешировании — команды `stop/start` нет,
  “выключение” через `softoff` или `hashpower,0` (не отправляйте 0!).
- Любые `ascset`-команды, меняющие частоту/напряжение, — вне гарантии.
