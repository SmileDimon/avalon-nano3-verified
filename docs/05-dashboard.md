# Best Share на дашборде без патча прошивки

Родной веб-интерфейс (`get_home.cgi`/`overview.html`) не отдаёт **Best Share**.
Патчить бинарь не нужно: рядом с майнером можно поднять sidecar-агент, который
читает API 4028 и добавляет блок в `overview.html` **один раз через SSH**.

Файлы:

- [`dashboard/agent_dashboard.py`](../dashboard/agent_dashboard.py) — мини-HTTP-сервер
  с эндпоинтом `/dashboard.js` (CORS `*`);
- [`dashboard/dashboard_patch.html`](../dashboard/dashboard_patch.html) — фрагмент,
  который вставляется в `overview.html`.

## Как это работает

1. Агент опрашивает майнер (`summary`, `devs`) и отдаёт JS с числами:
   Best Share (в эквиваленте хешей `Best Share × 2^32`), `MHS 5s` в TH/s.
2. В `overview.html` один раз вставляется тег `<script src="http://<PC>:8088/dashboard.js">`
   и место под значения.
3. Дашборд при загрузке подтягивает актуальные данные.

## Установка

На ПК, который видит майнер:

```bash
python3 dashboard/agent_dashboard.py --port 8088 --miner "$AVALON_IP:4028"
curl -s localhost:8088/dashboard.js
```

На майнере (по SSH, один раз):

```bash
# backup + правка overview.html
cp /mnt/heater/www/html/overview.html /mnt/heater/www/html/overview.html.bak
# вставить фрагмент из dashboard/dashboard_patch.html, заменив адрес агента
```

В `dashboard_patch.html` адрес агента по умолчанию `127.0.0.1:8088` — замените на
IP вашего ПК.

## Альтернативы

- Просто смотреть Best Share через API: `{"command":"summary"}` → поле
  `Best Share` (сырое значение умножается на 2³² для эквивалента хешей).
- Выводить на сторонний дашборд (Grafana/бот) — API отдаёт всё нужное.
- Полноценная интеграция в веб майнера — только правкой HTML/JS; прошивку
  трогать не требуется.

## Безопасность

- Агент слушает `0.0.0.0` и отдаёт данные с CORS `*` — держите его в доверенной
  LAN, не выставляйте в интернет.
- Порт 4028 майнера без пароля: любой в LAN может им управлять.
