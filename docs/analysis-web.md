# Веб-слой cgminer (Avalon K230 "heater") и встраивание разгона

Бинарь: `.../ubi_app_part_a/heater/app/btcminer` (ELF64 RISC-V, not stripped, cgminer 4.11.1 форк).
Веб: `.../ubi_app_part_a/heater/www/html/*.html`.
Проект Ghidra: `state/ghidra_projects/web_re` (отдельный от Lead'а). Дампы и скрипты: `web/dumps/`.

---

## 0. TL;DR

1. HTTP-сервер — **встроенный Mongoose** (`mg_*`), отдельный поток `http_thread`, слушает **0.0.0.0:80**.
   CGI — не отдельные процессы, а **жёстко зашитая цепочка `mg_http_match_uri()`** в двух функциях:
   `http_get_cgi_handler` и `http_post_cgi_handler`.
2. Авторизация — **cookie `auth`**, значение = `"ff0000ff" + sha256(пароль)[0:24]`, сравнивается
   с `webpass_syscfg()` (32 байта). Дефолт: **root / root** (в `confiles/usrcon/systemcfg_bak.ini`
   лежит `ff0000ff4813494d137e1631bba301d5` = `ff0000ff` + sha256("root")[:24]).
3. **Готового CGI для частоты/напряжения НЕТ.** Ни одна страница и ни один обработчик не трогают
   `frequency`/`voltage`. Единственный «производительный» параметр в вебе — `modeconf.cgi`
   (`mode=0..2`), это **heater/work level**, а не частота.
4. **CLI-опции `--avalon10-freq` / `--avalon10-voltage[-level]` в этой сборке инертны**: они парсятся
   в глобалы `opt_avalon12_freq` / `opt_avalon12_voltage_level`, но **читателей этих глобалов в
   драйвере нет** (xref — только записи). Полагаться на них для разгона нельзя.
5. **Зато живой API 4028 есть всегда** (`api_thread` создаётся безусловно, `opt_api_listen` никто
   не проверяет), слушает `opt_api_host = "0.0.0.0"`, порт `opt_api_port = 4028` (0xFBC),
   и команда **`ascset` не private** → доступна без пароля любому в LAN.
   Через неё работают: `frequency` (PLL, 4 значения), `hashpower` (напряжение, 300..350),
   `worklevel` (0..2, get/set), `reboot`, `factory`, `softoff/softon`, `help`.
6. **Максимально дешёвый путь разгона** — не трогать прошивку вообще: внешний мини-агент
   (`patches/oc_agent.py`) + страница (`patches/overclock.html`), которые дергают `ascset` по TCP.
   Второй вариант — встроить ту же страницу в `www/html` (app-раздел UBIFS) и оставить агент
   снаружи. Патч бинаря с новым CGI — возможно, но рискованно.

---

## 1. Как устроен HTTP-сервер

| Что | Символ / адрес | Комментарий |
|---|---|---|
| Поток сервера | `http_thread` @ `0x3ce70` | `mg_mgr_init`, `mg_http_listen(mgr,"0.0.0.0:80",cb,mgr)`, цикл `mg_mgr_poll(1000)` |
| Инициализация CGI-буферов | `cgi_init` @ `0x4bde0` | 5 попыток выделить `io_data` (0x20 + 0x400) и повесить в `api_io_head`; `cgi_io_data` |
| Колбэк Mongoose | `cb` @ `0x3cd80` → `http_cb` @ `0x47c20` → `http_cb.part.0` @ `0x47140` | `cb` реагирует на `MG_EV_HTTP_MSG` (9), сравнивает метод с `"GET"` / `"POST"` (`0x157c40`/`0x157c58`) |
| GET-роутер | `http_get_cgi_handler` @ `0x3d010` | цепочка `mg_http_match_uri`, отдаёт `pHTTP_TX` (буфер 0x50000) |
| POST-роутер | `http_post_cgi_handler` @ `0x3d310` | то же |
| Параметры формы | `get_http_param_value` @ `0x4ea60` | `mg_http_get_var(hm, name, BUFPUB, 0x800)`, т.е. **application/x-www-form-urlencoded, query тоже подходит** |
| Статика | `mg_http_serve_dir` @ `0x4a020` | корень **`/tmp/web/`** (строка `0x157d88`), а не `www/html` |
| Страницы | `load_*_page` (`load_login_page` @ `0x4cf50`, `load_cgminer_cfg_page` @ `0x4b800`, …) | читают `../www/html/<file>.html` через `fopen`; cwd процесса = `/mnt/heater/app` |

Важно: **общего раздатчика `www/html` нет**. HTML отдаётся только через именованные CGI-загрузчики
(`../www/html/xxx.html`), а `mg_http_serve_dir` смотрит в `/tmp/web/` (там только `log_nano.zip`).
Поэтому «просто положить новый .html в www» недостаточно — на него не будет маршрута.

Реплика: `mg_http_reply(param_1, 200, ..., "%s", pHTTP_TX)` — ответ 200 с телом; если обработчик
вернул `3` (serve_dir) — Mongoose отвечает сам; иначе `404 "Not found\n"` (`cb`).

### 1.1. Как начинается сервер

`cgminer_thread` @ `0x27de0`:
```
api_thr_id = 0;  thr_info_create(control_thr, 0, api_thread);   // ВСЕГДА
http_thr_id = 1; thr_info_create(0x239828, 0, http_thread);     // ВСЕГДА
```
`main` @ `0x15260` поднимает `cgminer_thread` отдельным потоком и крутит watchdog.
`http_thread` в свою очередь вызывает `cgi_init()` и `mg_http_listen(..., "0.0.0.0:80", cb, ...)`.

---

## 2. Таблица CGI-эндпоинтов

Аутентификация в таблице: **«cookie»** = обязателен валидный `Cookie: auth=<32 hex>`;
**«—»** = проверки нет (обработчик вызывается до/вне проверки cookie).

### 2.1. GET (`http_get_cgi_handler`)

| URI | Функция | Auth | Параметры | Что делает |
|---|---|---|---|---|
| `/sha256.min.js` | `load_sha_page` `0x4cfc0` | — | — | отдаёт `../www/html/sha256.min.js` |
| `/`, `/index.cgi`, `/login.cgi` | `load_login_page` `0x4cf50` | — | — | `login.html` |
| `/log_nano.zip` | `mg_http_serve_dir("/tmp/web/")` | — | — | архив логов из `/tmp/web/` |
| `/updatedashboard.cgi` | `get_system_overview` `0x4c4e0` | cookie | — | JS-вызов `UpdatePageCallback(...)` + сводка |
| `/get_minerinfo.cgi` | `get_minerinfo` `0x4c7a0` | cookie | — | MAC/SSID/IP/hwtype/status |
| `/get_home.cgi` | `get_home` `0x4c8f0` | cookie | — | `homeCallback({...})`: хешрейт, темп., кулеры, пул |
| `/updatenetwork.cgi` | `get_network_cfg` `0x4e2c0` | cookie | — | `NetworkCallback({...})`: ip/mask/gw/dns/protocal/apssid |
| `/wifi.cgi` | `load_wifi_page` `0x4d0c0` | cookie | — | `wifi.html` |
| `/get_local_ssid.cgi` | `get_wifi_local_ssid` `0x4e420` | cookie | — | список SSID |
| `/get_wifi_stats.cgi` | `get_wifi_stats` `0x4e470` | cookie | — | `wif_statsCallback({...})` |
| `/updatecglog.cgi` | `get_cgminer_log` `0x4cb50` | cookie | — | `CgLogCallback({cglog:...})` |
| `/updatecgconf.cgi` | `get_cgminer_config` `0x4cb70` | cookie | — | `CGConfCallback({pool1..3,worker1..3,passwd1..3,mode,mode_count,timezone,apssid})` |
| `/updateupgrade.cgi` | `get_guild_update` `0x4d640` | cookie | — | информация об апгрейде |
| `/upgrade_status.cgi` | `get_status_upgrade` `0x4d670` | cookie | — | статус апгрейда |
| `/updateadmin.cgi` | `get_administrator_page` `0x4e290` | cookie | — | `UpdatePageCallback({pageId:"admin"})` |
| `/dashboard.cgi`, `/network.cgi`, `/cgconf.cgi`, `/modeconf.cgi`, `/timezoneconf.cgi`, `/apssidconf.cgi`, `/cglog.cgi`, `/admin.cgi`, `/upgrade.cgi`, `/upload.cgi`, `/reboot.cgi`, `/resetfac.cgi`, `/logout.cgi`, `/wificlear.cgi` | — | — | — | GET-ветки нет, URI распознан → **отдаётся `login.html`** (даже с валидной cookie) |
| любой неизвестный URI | — | cookie | — | `mg_http_serve_dir("/tmp/web/")` (обычно 404) |

> GET-ветки для `dashboard/network/cgconf/modeconf/admin/cglog/upgrade/upload/reboot/...`
> отсутствуют: эти страницы открываются только POST-ом (формой `cgiform`), как в JS
> `tabChange()` — `cgiform.action = pageid + ".cgi"; cgiform.submit()`.

### 2.2. POST (`http_post_cgi_handler`)

| URI | Функция | Auth | POST-поля | Что делает |
|---|---|---|---|---|
| `/login.cgi` | `user_login_process` `0x4d360` | — | `username`, `passwd` | сверяет с `webuser`/`webpass`; успех → `overview.html` (или `wifi.html`, если SSID не настроен) |
| `/systemlog.cgi` | `load_systemlog_page` `0x4d030` | **—** (!) | — | `system_log.html` — **отдаётся до проверки cookie** |
| `/dashboard.cgi` | `load_overview_page` `0x4e6e0` | cookie | — | `overview.html` |
| `/network.cgi` | `network_config_process` `0x4e740` | cookie | `protocol`, `ip`, `mask`, `gateway`, `dns`, `dnsbak` | проверяет `inet_addr`, пишет netcfg + `dict_set*("netcfg",…)`, `set_network()` |
| `/cgconf.cgi` | `cgminer_config_process` `0x4b860` | cookie | `pool1`,`worker1`,`passwd1`,`pool2`,`worker2`,`passwd2`,`pool3`,`worker3`,`passwd3` | пишет `syscfg_pools()` и dict `cgminercfg` (url/user/pass + `standard`) |
| `/modeconf.cgi` | `device_mode_config_process` `0x4bbe0` | cookie | `mode` (0..2) | `avalon_set_heater_level(get_devices(0), 0, mode)` — CAN-команда 0x41, «Air Speed» |
| `/timezoneconf.cgi` | `device_timezone_config_process` `0x4bc50` | cookie | `timezone` | `set_timezone()` |
| `/cglog.cgi` | `cgminer_log_process` `0x4bd90` | cookie | `debugswitchbtn` | если параметр есть — просто `return` (в этой сборке переключение лога не реализовано); иначе отдаёт `cgminer_log.html` |
| `/admin.cgi` | `admin_process` `0x4d470` | cookie | `passwd`, `confirm` | если `passwd==confirm` → `webpass_syscfg() = passwd`, `dict_setstring("syscfg","webpass",...)`, флаг сохранения; отдаёт `login.html` (успех) или `administrator.html` (ошибка) |
| `/upgrade.cgi` | `upgrade_process` `0x4d6f0` | cookie | — | запуск прошивки |
| `/upload.cgi` | `upgrade_load` `0x4d790` | cookie | `begin`, `uploadbtn`, `end` — **не multipart**, а поток hex-чанков (`hex2bin` → `upgrade_buf` → `upgrade_aup()`/`web_upgrade()`) | загрузка образа |
| `/reboot.cgi` | `set_reboot("all")` `0xbe210` | cookie | (тело `reboot=1` игнорируется) | ставит `reboot_flag=1` |
| `/resetfac.cgi` | `factory_reset(0)` `0xbdfc0` | cookie | (тело `resetfac=1` игнорируется) | `cp /mnt/heater/confiles/usrcon/systemcfg_bak.ini` → reboot |
| `/logout.cgi` | `load_login_page` | cookie | — | отдаёт `login.html` (cookie не чистится!) |
| `/reboot_btn.cgi` | `load_reboot_page` `0x4d130` | cookie | — | `reboot.html` (он сам POST-ит `reboot.cgi`) |
| `/resetfac_btn.cgi` | `load_resetfac_page` `0x4d1a0` | cookie | — | `resetfac.html` |
| `/wifi.cgi` | `wifi_config` `0x4e540` | cookie | `ssid`, `identity`, `password` | настройка STA (+`wpa_supplicant`) |
| `/wificlear.cgi` | `wifi_clear` `0x4e500` | cookie | — | сброс wifi |
| прочее | — | cookie | — | `return 0` → 404 |

**Вывод по таблице:** ни один эндпоинт не принимает частоту/напряжение. Универсального
«set config» CGI нет: `cgconf.cgi` — только пулы, `admin.cgi` — только пароль,
`modeconf.cgi` — только `mode` 0/1/2, `timezoneconf.cgi` — только таймзона.
`modeconf.cgi` — это `heater level` (0/1/2), т.е. грубый тепловой/мощностной режим,
уже присутствующий в UI как «Air Speed» (Low/Medium/High).

---

## 3. Авторизация (детально)

* Cookie: имя **`auth`** (строка `0x157da0`), значение — ровно **32 символа**.
* Проверка в GET/POST:
  `mg_http_get_header(hm,"Cookie")` → `mg_http_get_header_var(..., "auth")` →
  `memcmp(webpass_syscfg(), value, 0x20) == 0`.
* `webpass_syscfg()` (`0xbce10`) возвращает `sysconfig + 0x691` (строка 32 байта + NUL).
* Формат пароля: `"ff0000ff" + sha256(plain)[0:24]` (см. `index.html`/`administrator.html`,
  `checkLogin()`/`changePasswd()`, и `init_config` @ `0xbb410`, где при загрузке ini
  проверяется префикс `ff0000ff` и длина 32; иначе строка хешируется и сохраняется).
* **Дефолт: `root` / `root`** — в `systemcfg_bak.ini`:
  `webuser = root`, `webpass = ff0000ff4813494d137e1631bba301d5`, что и есть sha256("root")[:24].
* Cookie ставит **клиентский JS** (`document.cookie = "auth=..."`), сервер `Set-Cookie` не отдаёт.
  Следствия:
  * нет серверной сессии/истечения — cookie = сам хеш пароля, **replayable**;
  * нет `HttpOnly`/`Secure` — крадётся любым XSS/расширением;
  * нет CSRF-токена: любая страница может отправить POST на майнер (формы без защиты);
  * `logout.cgi` cookie не инвалидирует;
  * `POST /systemlog.cgi` отдаёт страницу лога **без авторизации**;
  * «ISAJAX: yes» фронтенд шлёт, но сервер его **не проверяет** (строки в бинаре нет).
* Смена пароля (`admin.cgi`) требует `passwd == confirm`; в ini сохраняется уже хеш
  (`ff0000ff…`), сам пароль на устройстве нигде в открытом виде не лежит.

---

## 4. Конфигурация: где что лежит и как попадает в cgminer

### 4.1. Файлы

| Файл | Кто читает/пишет | Содержимое |
|---|---|---|
| `/data/usrcon/systemcfg.ini` | `init_config` `0xbb410`, `syscfg_*` | `[syscfg] work_level, ledmode, ledbright, ledtemper, ledrgb, webuser, webpass`; `[hwcfg] prod, model`; `[netcfg] net_proto, ip, mask, gateway, dns, dns_bak, ssid, password, apssid, timezone` |
| `/data/usrcon/cgminer.ini` | `init_cgminercfg` (внутри `init_config`), `cgminercfg_*` | `[cgminercfg] url0..2, user0..2, pass0..2, standard` |
| `/mnt/heater/confiles/usrcon/systemcfg_bak.ini` | `factory_reset` | эталон для factory reset (root/root, work_level=0, prod=Avalonnano, model=nano3) |
| `/data/usrcon/…`, `/mnt/heater/...` | — | app-раздел UBI смонтирован в `/mnt/heater`, cwd бинаря `/mnt/heater/app` |

`init_config` (0xbb410) читает оба ini через iniparser, валидирует диапазоны
(`work_level 0..2`, `ledmode 0..4`, `ledbright 0..100`, `ledtemper`, `ledrgb`) и при
необходимости перезаписывает файл.

### 4.2. Как формируется командная строка cgminer (важно!)

`main` вызывает `cgminercfg_assemble(buf)` @ `0xbd3e0`, затем режет строку по пробелам и
передаёт массив в `cgminer_thread` → `opt_parse`.

`cgminercfg_assemble` собирает:
```
"cgminer-nano"  +  <sysconfig+0x711 = cgminercfg:standard>  +  " -o url0 -u user0 -p pass0" ...
```
* `sysconfig+0x711` — это строка **`standard`** из `[cgminercfg]` (`0x64e769`).
* Значение по умолчанию: `syscfg_standard_options` = **`"--lowmem --real-quiet"`** (0x2370a0 → 0x1f1f20).
* Т.е. **всё, что лежит в `standard`, дословно становится argv cgminer**. Это единственная
  «легальная» точка, куда можно подсунуть `--avalon10-freq ...` без пересборки.

### 4.3. Что происходит с `--avalon10-freq` / `--avalon10-voltage[-level]`

Опции зарегистрированы в таблице `.data` около `0x236080..0x236248`:

| Опция (строка) | setter | куда пишет |
|---|---|---|
| `--avalon10-freq` (`0x152cb8`) | `set_avalonnano_freq` `0x2f2b0` | `opt_avalon12_freq` (`0x236ce8`) и `0x236cf0` — до 4 значений `f1:f2:f3:f4`, каждое ≤ 1195 |
| `--avalon10-freq-sel` (`0x152d10`) | `0x16370` (`set_int`) | `opt_avalon12_freq_sel` (`0x236d10`) |
| `--avalon10-voltage` (`0x152e80`) | `set_avalonnano_voltage` `0x2f400` | `opt_avalon12_voltage_level` (`0x236cf8`) = `(mV-1097)/4`, допустимо 2297..2497 mV → level 300..350 |
| `--avalon10-voltage-level` (`0x152ee8`) | `set_avalon12_voltage_level` `0x2f470` | `opt_avalon12_voltage_level`, 300..350 |

**Негативный результат (важен):** по xref'ам Ghidra у `opt_avalon12_freq` (0x236ce8) и
`opt_avalon12_voltage_level` (0x236cf8) есть **только записи** из этих setter'ов; ни
`avalonnano_detect`, ни `detect_modules`, ни `avalonnano_scanhash`, ни `polling`,
ни `avalonnano_api_stats` их не читают. `opt_set_avalon12_freq` / `opt_set_avalon12_voltage`
вообще имеют единственную ссылку — из таблицы опций.

⇒ В этой сборке `--avalon10-freq`/`--avalon10-voltage*` — **мёртвый код**: значения
парсятся и складываются в глобалы, но на PLL/напряжение не влияют. Рассчитывать на
«пропишу опцию в `standard` и перезагружусь» **нельзя** (проверять на железе, но код
говорит именно это).

Реально работают только **runtime-команды через `ascset`** (см. ниже) и `worklevel`.

---

## 5. API 4028

### 5.1. Включение, адрес, порт

* `cgminer_thread` **безусловно** создаёт `api_thread` (`thr_info_create(control_thr,0,api_thread)`),
  хотя `opt_api_listen` в BSS существует.
* В `api()` @ `0x14a830` **нет проверки `opt_api_listen`** (xref'ов на 0x23a46c нет вообще),
  нет и `opt_api_allow` (символа в бинаре нет). Есть только:
  * `opt_api_host` (`0x236a50`) = **`"0.0.0.0"`**;
  * `opt_api_port` (`0x236a58`) = **4028** (0xFBC);
  * `opt_api_network` (`0x23a46a`) = 0, но `api()` его не использует; в бинаре есть только
    строка `"API running in IP access mode on port %d (%d)"` (`0x222c50`) — режима
    «только localhost» больше нет.
* `api()` делает `socket()` → `SO_REUSEADDR` → `bind(opt_api_host:4028)` (retry 30 s) →
  `listen(backlog=100)` → `accept`-цикл. Сообщения об ошибках:
  `"API bind to port %d failed..."` (0x222bf8), `"API running in IP access mode..."`.
* **Итог: сервер API слушает 0.0.0.0:4028 всегда и без пароля.** Это одновременно
  удобная точка расширения и серьёзная дыра (в LAN кто угодно может `reboot`/`factory`).

### 5.2. Права команд

Таблица команд API в `.data` (по 0x20 байт): `[flags][name_ptr][func_ptr][flags2]`.
`ascset` = `0x237fb0`: name `0x233720`, func `0x144c60`, flags `0x1` → `allows_binary=1`,
**`is_private=0`**. В `setup_groups()` группа `R` (no-priv) = все не-private команды ⇒
**`ascset` доступен без авторизации** (в отличие от `switchpool`, у которого flags=0x100).

Список API-команд, зашитых в бинарь (строки 0x232e00..0x232f10):
`switchpool, addpool, poolpriority, poolquota, enablepool, disablepool, removepool, setpool,
privileged, devdetails, dbgstats, debug, setconfig, asc, ascenable, ascset, asccount, lcd,
lockstats, wifi, lcdset, time`.
(Команды `reboot`/`restart` в API нет; перезагрузка делается через `ascset …,reboot`.)

### 5.3. Формат `ascset`

Из `upstream_api.c` (совпадает с бинарём, `ascset` @ `0x144c60`):
```
{"command":"ascset","parameter":"<ascid>,<opt>[,<set>]"}
```
`ascid` — индекс ASC (`0` для единственного устройства), `opt` — имя из `device_cmds`,
`set` — аргумент. Ответ: `"ASC 0 set OK"` / `"ASC 0 set failed: <текст>"` /
`"ASC 0 set info: <текст>"` (для `help`/`get`).

**`device_cmds`** (`0x236a98`, по 0x18 байт: `name_ptr, handler, arg_required`):

| opt | handler | аргумент |
|---|---|---|
| `loop` | `set_avalon_device_loop` `0x29120` | — (только чтение, возвращает `LOOP[…]`) |
| `pdelay` | `set_avalon_device_pdelay` `0x28fa0` | 1..65535 мс |
| **`frequency`** | **`set_avalon_device_freq` `0x2eae0`** | `%d:%d:%d:%d-%d-%d-%d` |
| `led` | `set_avalon_device_led` `0x291a0` | |
| **`hashpower`** | **`set_avalon_device_hash_power` `0x29960`** | `300..350` (voltage level) |
| `fan-spd` | `set_avalon_device_fan_spd` `0x290d0` | |
| `factory` | `set_avalon_device_factory` `0x2cc40` | длинная строка |
| `reboot` | `set_avalon_device_reboot` `0x298b0` | |
| `softoff` / `softon` | `0x28f90` / `0x29950` | — |
| `upgrade` | `set_avalon_device_upgrade` `0x307b0` | |
| **`worklevel`** | **`set_avalon_device_worklevel` `0x2b9a0`** | `get` или `set,N` (N=0..2) |
| `password` | `set_avalon10_device_password` `0x29540` | |
| `help` | `set_avalon_device_help` `0x29070` | — (возвращает `"loop\|pdelay\|frequency\|…"`) |

#### `frequency` — точный формат

`set_avalon_device_freq` (`0x2eae0`) вызывает
`sscanf(arg, "%d:%d:%d:%d-%d-%d-%d", &f0,&f1,&f2,&f3, &module,&miner,&asic)`.

* `f0..f3` — 4 частоты (PLL-домена/чипа), каждое значение проверяется только `f3 <= 0x4AB (1195)`;
  **все 4 должны быть заданы**, иначе останутся неинициализированные значения стека.
* `module` обязан быть `0`.
* `miner` — `0..1` (`*(u8*)(dev+0x381c)`).
* `asic` — `0` = broadcast на все ASIC, иначе `1..N` (`*(u8*)(dev+0x381d)`).

Рабочий пример (равномерно 600 МГц на все домены и все чипы):
```
{"command":"ascset","parameter":"0,frequency,600:600:600:600-0-0-0"}
```
Драйвер кладёт 4 значения в `dev+0x4d74..0x4d80`, считает baud (`0x19000000/freq*0x53/100`)
и отправляет в K210/K230 CAN-кадр `"CN"` с кодом `0x32`, полезная нагрузка — 4×uint32 частоты.
Это **живое перепрограммирование PLL**, не требует reboot, но **не сохраняется** после
перезагрузки (в EEPROM/ini не пишется).

> Осторожно: формат восстановлен из кода; перед боевым применением обязательно прогнать
> `{"command":"ascset","parameter":"0,help"}` и `… "0,frequency,600:600:600:600-0-0-0"`
> на живом устройстве, начиная с щадящих значений (например 400:400:400:400).

#### `hashpower` — напряжение

`set_avalon_device_hash_power` (`0x29960`): `sscanf("%d")`, допустимо **300..350**.
Отправляет CAN-кадр с кодом `0x43` и 16-битным значением. Это voltage level:
`--avalon10-voltage` пересчитывает `mV → (mV-1097)/4`, т.е. level 300..350 ↔ **2297..2497 mV**.
Читать текущее напряжение можно из `estats` (`Vo[%d]`).

Пример:
```
{"command":"ascset","parameter":"0,hashpower,325"}
```

#### `worklevel`

`set_avalon_device_worklevel` (`0x2b9a0`):
* `"get"` → возвращает `"worklevel N"` (из `sysconfig[0xb11]`),
* `"set,N"`, N=0..2, при `dev+0x64a2 != 0` (не идёт калибровка) → CAN-кадр 0x8c байт,
  меняет рабочий уровень heater'а. Это то же, что `modeconf.cgi` (mode 0..2), но через API.
```
{"command":"ascset","parameter":"0,worklevel,get"}
{"command":"ascset","parameter":"0,worklevel,set,1"}
```
Уровень **не записывается приложением в `systemcfg.ini`**: `syscfg_set_work_level` (`0xbd360`)
существует, но **вызовов у него нет** (проверено xref'ами). На старте `detect_modules`
читает `syscfg_work_level()` из ini и пушит уровень в slave (`DO SET WORK LEVEL TO SLAVE: %d`),
поэтому после reboot скорее всего вернётся значение из ini (`work_level = 0`), а не
последний `set` — это надо проверить на железе. Текущий уровень для UI берётся из
`dev+0x37e0` (`get_cgminer_config`) / `WORKLEVEL[]` в estats.

### 5.4. Полезные read-only команды

* `{"command":"estats"}` — по устройству: `TMax[] TAvg[] TarT[] Fan1[] FanR[] Vo[] PS[...]
  GHSspd[] DHspd[] GHSmm[] GHSavg[] WU[] Freq[%.2f] Led[] PLL0..n[...]` — **отсюда можно
  показывать текущие частоту (`Freq`) и напряжение (`Vo`)**.
* `{"command":"summary"}`, `{"command":"pools"}`, `{"command":"devdetails"}` — стандартные.
* `{"command":"ascset","parameter":"0,hashpower"}` — вернёт `PS[7 значений]` (датчики мощности).

---

## 6. Можно ли разгонять через существующий веб? — **НЕТ**

Причины:
1. В `http_get_cgi_handler`/`http_post_cgi_handler` нет ни одного маршрута, принимающего
   `freq`/`voltage`/`hashpower`; grep по всем 14 HTML не находит таких полей.
2. `modeconf.cgi` (`mode=0..2`) — это `avalon_set_heater_level()`, т.е. **work level**,
   а не частота; он уже есть в UI («Air Speed»), но даёт лишь 3 грубых режима.
3. Статические файлы отдаются из `/tmp/web/`, а HTML — только через загрузчики с жёстко
   прописанными именами (`../www/html/xxx.html`); «свободной» статики/нового маршрута нет.
4. Браузер не умеет говорить по «сырому» TCP с портом 4028, поэтому страница сама по себе
   (даже добавленная в www) не сможет дёрнуть `ascset` — нужен HTTP-посредник.

Что **уже** можно менять через веб: пароль (`admin.cgi`), пулы (`cgconf.cgi`), work level
(`modeconf.cgi`), таймзону, wifi, network, reboot/factory/upgrade. Частоту/напряжение — нет.

---

## 7. Варианты встраивания разгона

### Вариант A (рекомендуемый, риск низкий) — внешний агент + страница, прошивку не трогаем

Идея: на любом хосте в LAN (Raspberry Pi, роутер, ПК) поднимается `patches/oc_agent.py`
(Python 3, только stdlib). Он:
* отдаёт `overclock.html` (UI);
* по `GET /api/status` опрашивает `estats` и `ascset 0,worklevel,get`, парсит `Freq[]`, `Vo[]`;
* по `POST /api/set` валидирует и отправляет `ascset frequency` / `hashpower` / `worklevel`.

Плюсы: 0 изменений в прошивке, API 4028 и так открыт, откат — просто выключить агент.
Минусы: ещё один хост/сервис; UI живёт на другом origin (для встраивания — CORS включён).
Риск: **низкий** (единственный реальный риск — оставить агент без сетевого ACL; сам агент
не хранит секретов, но и API майнера не авторизует).

Готовые файлы: `patches/oc_agent.py`, `patches/overclock.html`, `patches/curl_examples.sh`.

### Вариант B (встроить страницу в веб майнера, риск средний) — www + агент

Так как нового маршрута без патча бинаря не появится, страницу можно **подменить/дополнить
в существующем HTML** (например, `cgminercfg.html`, который отдаётся `/cgconf.cgi` после
логина) — вставить блок «Overclock», который через `fetch()` ходит на агент из варианта A
(CORS `*`). Либо заменить `overview.html`/`administrator.html`.
Плюсы: выглядит как родной веб, один логин. Минусы: правка файлов на UBIFS, страница
зависит от внешнего агента; при обновлении прошивки правка теряется.
Риск: **средний** (запись в app-раздел; см. §8).
Файл-сниппет: `patches/embed_overclock_section.html`.

### Вариант C (самодостаточно на устройстве, риск средне-высокий) — busybox httpd + CGI

Если есть root-shell на майнере:
* положить `patches/cgi_overclock.sh` в `/mnt/heater/www/cgi-bin/oc` (или `/tmp/web/cgi-bin/`);
* поднять `busybox httpd -p 8081 -h /mnt/heater/www -c /tmp/httpd.conf` с `cgi-bin`;
* CGI читает `$CONTENT_LENGTH`/stdin, формирует JSON и отправляет его в `127.0.0.1:4028`
  через `nc`/`printf`.
Плюсы: не нужен внешний хост, всё на майнере. Минусы: нужен shell/инициализация при
загрузке (нет штатного хука в `/data`, придётся добавлять в `/etc/init.d` rootfs или
запускать вручную), второй веб-сервер, busybox `nc` без `-q` может «залипать».
Риск: **средне-высокий** (персистентность в rootfs/init, больше кода на устройстве).

### Вариант D (патч бинаря, риск высокий) — новый CGI `/overclock.cgi`

Точка расширения — `http_post_cgi_handler` @ `0x3d310` (и GET @ `0x3d010`).
Минимальный патч:
1. Найти code cave в `.text` (padding после функций) либо добавить LOAD-сегмент.
2. Вставить функцию-обработчик, которая:
   * `get_http_param_value(req, "freq")`, `…("volt")`, `…("worklevel")`;
   * проверяет `Cookie: auth` так же, как остальные ветки (`mg_http_get_header`,
     `mg_http_get_header_var`, `memcmp(webpass_syscfg(),…,0x20)`);
   * `cgpu = get_devices(0)` (`0x19290`);
   * `set_avalon_device_freq(cgpu, "F:F:F:F-0-0-0", buf)` (`0x2eae0`) и/или
     `set_avalon_device_hash_power(cgpu, "325", buf)` (`0x29960`);
   * `load_html_file("../www/html/cgminercfg.html", out)` для ответа.
3. В `http_post_cgi_handler` первой строкой добавить `mg_http_match_uri(hm,"/overclock.cgi")`
   и переход на новую функцию (нужно ~3 инструкции, можно уместить в украденный слот
   неиспользуемого маршрута, например `/apssidconf.cgi`, который POST не обрабатывает).
4. Не забыть `gp = 0x239c40` (gp-relative обращения) и сохранение `ra`.
Плюсы: нативно, без внешних сервисов. Минусы: RISC-V, ручная сборка кода, нет места под
строки (можно переиспользовать существующую строку), риск «окирпичивания» при ошибке,
нужна проверка на железе.
Риск: **высокий**. Делать только при наличии восстановления (TF/USB recovery, доступ к UART).

### Вариант E (не рекомендуется) — `--avalon10-freq` в `standard`

Технически можно дописать в `/data/usrcon/cgminer.ini`:
```
[cgminercfg]
standard = --lowmem --real-quiet --avalon10-freq 600:600:600:600 --avalon10-voltage-level 325
```
и перезагрузиться: `cgminercfg_assemble` подставит это в argv. **Но** по §4.3 значения
попадают в глобалы без читателей ⇒ скорее всего **ничего не изменится**. Годится только
как эксперимент/для проверки гипотезы, не как решение.

---

## 8. Правка `www` в прошивке (для варианта B)

### 8.1. Где лежит

* app-раздел UBI (`app_a.ubi`, `/dev/mtd10`/`/dev/mtd11` по `sw-description`), внутри —
  `heater/app/btcminer`, `heater/confiles/…`, `heater/www/html/…`.
* Монтируется в **`/mnt/heater`** (косвенно: `factory_reset` копирует
  `/mnt/heater/confiles/usrcon/systemcfg_bak.ini`; `main` делает
  `log_init("../confiles/zlog.conf")`, т.е. cwd = `/mnt/heater/app`).
* Соответственно веб: **`/mnt/heater/www/html/`**, файлы `../www/html/*.html` из бинаря.

### 8.2. Как подменить на живом устройстве (нужен root)

```sh
mount | grep /mnt/heater            # понять ro/rw и ФС (ожидается ubifs)
mount -o remount,rw /mnt/heater
cp /mnt/heater/www/html/cgminercfg.html /mnt/heater/www/html/cgminercfg.html.bak
cp /tmp/new_cgminercfg.html /mnt/heater/www/html/cgminercfg.html
sync
mount -o remount,ro /mnt/heater
```
Замечания:
* Если раздел смонтирован ro и remount не проходит — только пересборка образа/прошивка.
* Права: файлы `-rwxrwxrwx` в распакованном образе, владелец root; достаточно `0644`.
* Кэш браузера: страницы отдаются с `Cache-Control: no-cache` в `<meta>`, но лучше
  добавить `?v=2` или очистить кэш.
* Обновление прошивки перезапишет app-раздел — правку нужно повторять.

### 8.3. Пересборка `app_a.ubi` (если правим образ, а не устройство)

1. Распаковать: `ubireader_extract_images`/`ubireader_extract_files` (пакет `ubi_reader`)
   либо `mount -t ubifs` на хосте с mtdram.
2. Изменить `heater/www/html/*.html`.
3. Собрать обратно: `mkfs.ubifs` + `ubinize` с **теми же** параметрами UBI
   (PEB/LEB size, sub-page, VID offset, volume name), что у исходного `app_a.ubi`.
4. Прошить: `ubiformat /dev/mtd10 -f app_a.ubi` (или `ubiupdatevol`), **только** при
   наличии восстановления.
5. Обновлять `.swu` бессмысленно без приватного ключа: `sw-description.sig` — подпись
   вендора, а `sha256` образов в `sw-description` придётся менять, что потребует
   пересборки подписи. Штатный `upload.cgi`/`upgrade.cgi` использует swupdate и,
   скорее всего, отвергнет неподписанный образ.

Итог: для «добавить страницу» дешевле править файл на устройстве (8.2), а не образ.

---

## 9. Минимальный практический рецепт (вариант A)

1. На Linux-хосте в той же сети:
   ```sh
   MINER_HOST=192.168.1.100 MINER_PORT=4028 PORT=8080 python3 patches/oc_agent.py
   ```
2. Открыть `http://<host>:8080/` — страница `overclock.html`.
3. Проверить связь: `GET /api/status` → должны прийти `Freq[…]`, `Vo[…]`, `worklevel`.
4. Выставить, например, частоту 400 (щадяще), напряжение 325, worklevel 0 → Apply.
5. Убедиться в росте `Freq`/`GHS 5m` и отсутствии роста температур/ошибок HW.
6. Для отката: `ascset frequency` на дефолт (снять текущий `Freq` из `estats` **до**
   изменения и записать) либо перезагрузка — частота/напряжение не сохраняются.

Curl-примеры (без агента, напрямую в 4028):
```sh
printf '%s\n' '{"command":"estats"}' | nc -w 3 192.168.1.100 4028
printf '%s\n' '{"command":"ascset","parameter":"0,help"}' | nc -w 3 192.168.1.100 4028
printf '%s\n' '{"command":"ascset","parameter":"0,worklevel,get"}' | nc -w 3 192.168.1.100 4028
printf '%s\n' '{"command":"ascset","parameter":"0,frequency,400:400:400:400-0-0-0"}' | nc -w 3 192.168.1.100 4028
printf '%s\n' '{"command":"ascset","parameter":"0,hashpower,325"}' | nc -w 3 192.168.1.100 4028
```
(в `patches/curl_examples.sh` — то же с проверкой ответа и комментариями).

---

## 10. Риски и ограничения разгона

| Риск | Детали | Смягчение |
|---|---|---|
| Температура/перегрев | heater-платформа, `worklevel` и частота греют ASIC; `TarT`/`TMax` в estats | поднимать ступенчато, следить за `TMax`, `FanR`, `HashStatus` |
| Нет persistence | `frequency`/`hashpower` живут до reboot | агент хранит целевые значения и переприменяет после перезагрузки (опрос `estats`) |
| Неверный формат freq | при <4 значениях — неинициализированный стек, мусор в PLL | всегда 4 значения `f:f:f:f-0-0-0`, валидация в агенте |
| Диапазон | freq ≤ 1195 (реально 25..800 по help), voltage level 300..350 | клиппинг в агенте, «safe defaults» |
| Напряжение не читается как setpoint | `hashpower` без аргумента отдаёт датчики мощности, не уставку | читать `Vo[]` из estats до/после |
| API без пароля на 0.0.0.0 | кто угодно в LAN может `reboot`/`factory`/`frequency` | изолировать VLAN/firewall; не публиковать 4028 в WAN; в идеале — патч бинаря с `opt_api_listen`/allow |
| Веб-cookie = хеш пароля | replayable, нет HttpOnly/CSRF | не использовать веб в недоверенной сети; сменить дефолтный root/root |
| Правка UBIFS | ошибка → не стартует app | бэкап файла, remount ro, проверка `sync`, доступ к UART/recovery |

---

## 11. Карта адресов (для патчей/дальнейшего RE)

```
http_thread              0x3ce70     api_thread             0x14c6b0
cb                       0x3cd80     api                    0x14a830
http_get_cgi_handler     0x3d010     cgminer_thread         0x27de0
http_post_cgi_handler    0x3d310     main                   0x15260
cgi_init                 0x4bde0     get_http_param_value   0x4ea60
mg_http_serve_dir        0x4a020     load_html_file         0x4cc70
admin_process            0x4d470     user_login_process     0x4d360
cgminer_config_process   0x4b860     device_mode_config_process 0x4bbe0
get_cgminer_config       0x4cb70     get_home               0x4c8f0
get_network_cfg          0x4e2c0     update_web_value       0x4bf10
init_config              0xbb410     cgminercfg_assemble    0xbd3e0
factory_reset            0xbdfc0     set_reboot             0xbe210
syscfg_get               0xbd3b0     syscfg_set_work_level  0xbd360
avalon12_set_device      0x293b0     device_cmds            0x236a98
set_avalon_device_freq   0x2eae0     set_avalon_device_hash_power 0x29960
set_avalon_device_worklevel 0x2b9a0  set_avalon12_voltage_level 0x2f470
set_avalonnano_freq      0x2f2b0     set_avalonnano_voltage 0x2f400
opt_api_host             0x236a50 ("0.0.0.0")
opt_api_port             0x236a58 (4028)
opt_api_listen           0x23a46c (BSS, никем не читается)
opt_avalon12_freq        0x236ce8 (write-only)
opt_avalon12_voltage_level 0x236cf8 (write-only)
sysconfig                0x64e058    standard = sysconfig+0x711
syscfg_standard_options  0x2370a0 -> "--lowmem --real-quiet"
default webpass hash     0x237739 -> "ff0000ff4813494d137e1631bba301d5"
```

---

## 12. Что смотреть в дампах

| Файл | Содержимое |
|---|---|
| `dumps/web_dump1.txt` | `cgi_init`, `http_thread`, `http_cb`, GET/POST роутеры, `admin_process`, `get_http_param_value`, `update_web_value`, `cgminercfg_assemble`, `syscfg_*`, `set_avalon12_voltage_level`, `set_avalon_device_worklevel`, `avalon12_set_device` |
| `dumps/web_dump2.txt` | `cgminer_config_process`, `device_mode_config_process`, `get_cgminer_config`, `user_login_process`, `factory_reset`, `set_reboot`, `get_home`, `get_minerinfo` + xref строк `--avalon10-*`, `cgminer.ini`, `webpass` |
| `dumps/web_dump3.txt` | `main`, `api_thread`, `init_config`, `write_config`, `set_avalonnano_freq/voltage`, `avalon_set_heater_level`, `cb` + xrefs `opt_avalon12_*`, `opt_api_*` |
| `dumps/web_dump4.txt` | `avalon12_prepare`, `cgminer_thread` (безусловный запуск API/HTTP), `api()` (bind/listen), `get_system_overview`, `load_html_file`, `misc_thread` |
| `dumps/web_dump5.txt` | `set_avalon_device_help` (`name\|name\|…`), `loop/pdelay/softon/softoff/fan_spd`, `mg_http_serve_dir` |
| `dumps/web_dump6.txt` | `network_config_process` (protocol/ip/mask/gateway/dns/dnsbak), `device_timezone_config_process` (`timezone`), `cgminer_log_process` (`debugswitchbtn`), `wifi_config` (ssid/identity/password), `upgrade_load` (begin/uploadbtn/end) |
| `dumps/xrefs.txt` | xrefs на `opt_api_listen/port/network`, `opt_avalon12_*`, `http_thread`, Webpass |
| `dumps/xrefs2.txt` | xrefs на `syscfg_set_work_level` (вызовов нет) и вторую половину `opt_avalon12_freq` |
| `dumps/scan_data.py`, `scan2.py` | разбор таблиц `.data` (device_cmds, таблица опций) |
| `dumps/DumpAnalysis.java`, `DumpXrefs.java` | скрипты Ghidra (копии; проект `web_re`) |
