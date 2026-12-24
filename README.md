# Rebecca Ops Bot 🤖

ربات تلگرامی برای بررسی و رفع خودکار مشکلات **پنل Rebecca**، **سرورهای خارج/ایران**، **تانل‌های Backpack (xdi)** و **Xray**؛ به‌همراه ابزار افزودن استاندارد نوت **WireGuard** به‌عنوان اوتباند روی نود دلخواه و روت کردن پورت مشخص به آن.

> قبل از هر تغییری، ربات لیست دقیق تغییرات را در تلگرام نشان میدهد و فقط بعد از تأیید شما اجرا میکند. همه تغییرات ابتدا بکاپ میگیرند، کانفیگ Xray با `xray run -test` اعتبارسنجی میشود و سپس در دیتابیس پنل اعمال میشود.

---

## 🚀 نصب و مدیریت سریع (یک‌خطی)

### نصب
```bash
curl -fsSL https://raw.githubusercontent.com/hayousef68/Rebecca-Ops-Bot/main/scripts/install.sh | sudo bash
```
اسکریپت پیش‌نیازها (python3/venv/git/curl)، کد را در `/opt/rebecca-ops-bot`، virtualenv، `config.json`، سرویس systemd و دستور مدیریت `rebecca-ops-bot` را نصب می‌کند.

بعد از نصب، توکن ربات و آیدی تلگرام خود را تنظیم و سرویس را فعال کنید:
```bash
sudo nano /opt/rebecca-ops-bot/config.json
sudo systemctl enable --now rebecca-ops-bot
sudo rebecca-ops-bot status
```

### آپدیت (یک‌خطی)
```bash
curl -fsSL https://raw.githubusercontent.com/hayousef68/Rebecca-Ops-Bot/main/scripts/update.sh | sudo bash
```
کد را از `main` می‌گیرد، وابستگی‌ها را به‌روز می‌کند و سرویس را ری‌استارت می‌کند. `config.json` دست‌نخورده می‌ماند.

### حذف (یک‌خطی)
```bash
curl -fsSL https://raw.githubusercontent.com/hayousef68/Rebecca-Ops-Bot/main/scripts/uninstall.sh | sudo bash
```
سرویس را متوقف و حذف می‌کند و قبل از پاک‌کردن پوشه، از `config.json` و `backups/` در `/root/rebecca-ops-bot-backup-<تاریخ>/` بکاپ می‌گیرد.

حذف کامل همراه با کانفیگ و بکاپ‌ها:
```bash
curl -fsSL https://raw.githubusercontent.com/hayousef68/Rebecca-Ops-Bot/main/scripts/uninstall.sh | sudo bash -s -- --purge
```

### دستورهای مدیریتی
```bash
sudo rebecca-ops-bot status          # وضعیت سرویس
sudo rebecca-ops-bot restart         # ری‌استارت ربات
sudo rebecca-ops-bot start           # اجرا
sudo rebecca-ops-bot stop            # توقف
sudo rebecca-ops-bot logs 200        # ۲۰۰ خط آخر لاگ
sudo rebecca-ops-bot follow          # لاگ زنده (Ctrl+C برای خروج)
sudo rebecca-ops-bot config          # ویرایش config.json
sudo rebecca-ops-bot audit           # بررسی کامل از خط فرمان
sudo rebecca-ops-bot errors          # خطاهای لاگ‌ها از خط فرمان
sudo rebecca-ops-bot phpmyadmin      # بررسی phpMyAdmin پنل
sudo rebecca-ops-bot heal            # رفع خودکار از خط فرمان
sudo rebecca-ops-bot test            # اجرای تست‌ها
sudo rebecca-ops-bot version         # نسخه نصب‌شده
sudo rebecca-ops-bot update          # آپدیت + ری‌استارت
sudo rebecca-ops-bot uninstall       # حذف با نگه‌داشتن بکاپ کانفیگ
```

معادل‌های مستقیم systemd/journalctl:
```bash
sudo systemctl status rebecca-ops-bot
sudo systemctl restart rebecca-ops-bot
sudo systemctl stop rebecca-ops-bot
sudo systemctl start rebecca-ops-bot
sudo journalctl -u rebecca-ops-bot -f
sudo journalctl -u rebecca-ops-bot -n 200 --no-pager
sudo journalctl -u rebecca-ops-bot --since "1 hour ago"
```

اجرای دستی برای دیباگ (بدون systemd):
```bash
cd /opt/rebecca-ops-bot && sudo ./.venv/bin/python bot.py
```

بکاپ دستی کانفیگ:
```bash
sudo cp /opt/rebecca-ops-bot/config.json /root/rebecca-ops-bot-config-backup.json
```

مسیرها: برنامه `/opt/rebecca-ops-bot`، سرویس `/etc/systemd/system/rebecca-ops-bot.service`، دستور مدیریت `/usr/local/bin/rebecca-ops-bot`، بکاپ‌های تغییرات کانفیگ در `/opt/rebecca-ops-bot/backups/` و `/root/backups/opsbot/` روی سرورهای نود.

---

## ۱) امکانات

### بررسی کامل (`/audit`)
- **پنل:** وضعیت نودها (`connected`/`xray_status`)، اختلاف `desired_revision` و `applied_revision`، آخرین heartbeat، عملیات گیرکرده (`node_operations`)، عملیات ناموفق، تغییرات اخیر (`recent_actions` شامل حذف/ساخت/ویرایش اینباند و چرخش کلید).
- **نودهای یتیم:** پیدا کردن سرویس‌های `rebecca-node` و پردازش‌های `xray` که به هیچ نود فعالی تعلق ندارند (مثلاً سرویس نود حذف‌شده که هنوز اجرا می‌شود).
- **شنود تکراری:** پیدا کردن پورت‌هایی که بیش از یک پردازش Xray/Backpack روی آن گوش می‌دهند (علت اصلی خطای «گاهی به Xray اشتباه وصل می‌شود»).
- **Xray:** اعتبارسنجی JSON، کلیدهای WireGuard (طول و base64 صحیح بودن)، ارجاع‌های روتینگ به اینباند/اوتباند ناموجود، روتینگ تکراری، مقایسه اینباند/اوتباند کانفیگ با `xray api lsi/lso` (تشخیص handler بارگذاری‌نشده مثل `Xhandler not found`).
- **تانل:** وضعیت سرویس `backpack`، پورت‌های کانفیگ در برابر پورت‌های شنودشده، پورت‌های تکراری در کانفیگ، پورت‌های فورواردشده‌ای که سمت خارج شنود ندارند، پورت‌های Xray خارج که فوروارد نشده‌اند، خطای `cannot bind`، رویدادهای `still not answering`، خطای هندشیک (`handshake did not complete`) و **عدم تطابق کانفیگ dial ایران با listen خارج** (پورت/توکن).
- **پنل/اینباند:** اینباندهای جدول پنل که در کانفیگ نودهای فعال نیستند، هاست‌های یتیم، و اینباندهای کانفیگ که در جدول پنل نیستند.
- **phpMyAdmin داخلی:** خواندن تنظیمات `phpmyadmin_*` از جدول `settings` پنل (بدون نمایش رمز)، بررسی فعال بودن، مسیر، پورت gateway واقعی پنل، وجود فایلهای `/usr/share/phpmyadmin` و سوکت php-fpm، سرویسهای `mysql/mariadb`/`php*-fpm`/`rebecca-server` و پاسخ HTTP محلی و عمومی (`/api/settings/phpmyadmin/embed/`). فیلد `phpmyadmin_port` در Rebecca فعلی فقط metadata است و phpMyAdmin از طریق gateway پنل سرو میشود؛ ربات این را بهعنوان اطلاع گزارش میدهد، نه خطا. رمزها و پارامترهای حساس URL هرگز نمایش داده نمیشوند.
- **خطاهای واقعی لاگ‌ها:** اسکن لاگ‌های ۲۴ ساعت اخیر `rebecca`، `rebecca-webapp`، `rebecca-bot`، ایجنت‌های نود (`asli2`، `nod3354` و...)، `backpack`، `dmesg` و `node_operations` پنل. خطاها دسته‌بندی می‌شوند: کلید نامعتبر WireGuard، `runtime topology apply failed`، `handler not found`، `xray recovery gave up`، `panic`، خطای هندشیک/قطع تانل، `cannot bind`، `node gRPC dial failed`، خطای شبکه ربات تلگرام پنل، خطای دیتابیس و OOM.
- **بررسی‌های مبتنی بر کد پنل Rebecca (Go):** ربات همان قواعد `internal/app/xrayconfig`، `internal/app/system` و `internal/app/nodecontroller` پنل را روی دیتابیس و کانفیگ‌های واقعی اجرا می‌کند: کانفیگ مؤثر هر نود (حالت `default` از جدول `xray_config` و حالت `custom` از `nodes.xray_config`)، اعتبارسنجی اینباند/اوتباند/روتینگ، فایل‌های گواهی TLS که پنل قبل از ارسال به نود داخل کانفیگ می‌کند، جداول ضروری دیتابیس، عملیات `retrying`/گیرکرده/نود حذف‌شده، خطای اشتراک اوتباند، تلگرام/بکاپ/وبهوک، و وضعیت اتصال مدیریتی نودها (`node_control_transports`). جزئیات در بخش «عیب‌یابی طبق کد پنل Rebecca».

### رفع مشکلات (`/fix` و `/heal`)
- **`/heal` (دستیار کامل):** ابتدا همه خطاهای ساختاری و لاگ را شناسایی می‌کند، سپس موارد قابل رفع را با تأیید انجام می‌دهد:
  - توقف/غیرفعال‌سازی سرویس‌های نود حذف‌شده یا یتیم + حذف Xrayهای اضافه (هرگز به سرویس نود فعال دست نمی‌زند).
  - پاک‌کردن عملیات گیرکرده (`handler not found` / `sync_config` گیرکرده) و ری‌استارت ایجنت برای اعمال نسخه جدید.
  - **تعمیر کانفیگ Xray:** اگر کلید WireGuard یک اوتباند نامعتبر باشد، کلید صحیح همان endpoint را از نود دیگر پیدا و جایگزین می‌کند؛ اگر پیدا نشد اوتباند خراب را حذف و روتینگش را به `DIRECT` تغییر می‌دهد. اگر کانفیگ هنوز با `xray -test` رد شود، آخرین بکاپ سالم نود را برمی‌گرداند.
  - ری‌استارت ایجنت/نود در خطاهای `xray recovery gave up`، `panic`، `node gRPC dial failed` یا `xray_status != running`.
  - حذف پورت‌های تکراری از کانفیگ تانل (با بکاپ؛ اعمال کامل پس از ری‌استارت بعدی تانل یا cron).
  - مواردی که نیاز به تصمیم انسان دارند (مثل عدم تطابق پورت/توکن دو سر تانل یا خطای شبکه گذرای تلگرام پنل) در بخش «نیاز به بررسی دستی» گزارش می‌شوند و ربات خودسرانه تغییرشان نمی‌دهد.
  - در پایان، بررسی کامل دوباره اجرا و وضعیت قبل/بعد گزارش می‌شود.
- **`/errors`:** فقط نمایش خطاهای واقعی لاگ‌ها با تعداد تکرار و آخرین خط، بدون تغییر چیزی.
- تمام رفع‌ها با نمایش برنامه تغییرات، تأیید تلگرامی، بکاپ و اعتبارسنجی `xray run -test` انجام می‌شود. دکمه «بله» تنها بعد از نمایش لیست تغییرات معتبر است؛ بدون تأیید، ربات دوباره لیست را نشان می‌دهد و هیچ کاری انجام نم‌دهد.
- **`/phpmyadmin`:** وضعیت کامل phpMyAdmin داخلی پنل را بدون نمایش رمزها نشان می‌دهد.

### نوت WireGuard (`/wg`)
1. نوت را به‌صورت متن یا فایل `.conf` بفرستید.
2. ربات `[Interface]` و `[Peer]` را پارس و کلیدها را اعتبارسنجی می‌کند (کلید باید base64 معتبر و ۳۲ بایتی باشد؛ اشتباهاتی مثل گذاشتن IP در فیلد PrivateKey رد می‌شود).
3. نود فعال را از دکمه‌ها انتخاب می‌کنید.
4. پورت/اینباندی که باید به این اوتباند روت شود را انتخاب می‌کنید (یا «فقط اوتباند بدون روتینگ»).
5. نام تگ اوتباند را وارد می‌کنید (یا `default`).
6. ربات اوتباند استاندارد Xray می‌سازد:
   ```json
   {
     "tag": "wg_1212",
     "protocol": "wireguard",
     "settings": {
       "secretKey": "<PrivateKey>",
       "address": ["10.66.66.2/32"],
       "peers": [{
         "publicKey": "<PublicKey>",
         "endpoint": "host:51820",
         "allowedIPs": ["0.0.0.0/0", "::/0"],
         "preSharedKey": "<PresharedKey>",
         "keepAlive": 25
       }],
       "mtu": 1420,
       "workers": 2,
       "noKernelTun": false
     }
   }
   ```
7. روتینگ: قانون `{"type":"field","inboundTag":["<tag>"],"outboundTag":"wg_1212"}` قبل از قانون catch-all درج و قوانین قدیمی همان اینباند اصلاح می‌شوند.
8. ابتدا `xray run -test` روی همان سرور اجرا می‌شود؛ در صورت خطا هیچ تغییری اعمال نمی‌شود.
9. بکاپ محلی (`backups/`) و بکاپ سرور (`/root/backups/opsbot/`) ذخیره می‌شود.
10. `nodes.xray_config` به‌صورت base64 امن به‌روزرسانی و `desired_revision` افزایش می‌یابد؛ ربات تا اعمال شدن منتظر می‌ماند و در صورت گیرکردن یک‌بار ایجنت را ری‌استارت می‌کند؛ سپس وجود اوتباند را با `xray api lso` تأیید می‌کند.

---

## ۲) پیش‌نیازها

- پایتون ۳.۱۰ یا بالاتر روی ماشینی که ربات اجرا می‌شود (ویندوز/لینوکس).
- دسترسی SSH (root) به هر چهار سرور و به سروری که MySQL پنل روی آن است (پیش‌فرض: `IP سرور پنل`).
- دستور `mysql` روی سرور پنل (همان‌طور که الان هست).
- توکن ربات تلگرام از [@BotFather](https://t.me/BotFather) و آیدی عددی خودتان از [@userinfobot](https://t.me/userinfobot).

نصب:

```bash
cd rebecca-ops-bot
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux:
source .venv/bin/activate
pip install -r requirements.txt
```

---

## ۳) تنظیمات (`config.json`)

`config.json` شامل اطلاعات واقعی سرورهاست؛ دسترسی فایل را محدود کنید (`chmod 600 config.json`).

| بخش | توضیح |
|---|---|
| `telegram.token` | توکن ربات |
| `telegram.allowed_user_ids` | لیست آیدی عددی تلگرام مجاز؛ اگر خالی باشد هیچ‌کس دسترسی ندارد |
| `panel.ssh` | مشخصات SSH سروری که MySQL پنل روی آن است |
| `panel.mysql_bin` / `panel.database` | مسیر/نام دستور mysql و نام دیتابیس (`rebecca`) |
| `servers.<alias>` | سرورهای `foreign` و `iran`؛ برای هر `iran` باید `tunnel_unit`، `tunnel_config` و `pair` تنظیم شود |
| `audit.ignored_forward_ports` | پورت‌هایی که عمداً از این تانل‌ها فوروارد نمی‌شوند (پیش‌فرض `6644,7790`) |
| `audit.log_lookback_hours` | بازه زمانی اسکن لاگ‌های خطا (پیش‌فرض ۲۴ ساعت) |
| `audit.local_backup_dir` | مسیر بکاپ محلی (پیش‌فرض `./backups`) |
| `audit.backup_dir` | مسیر بکاپ روی سرور نود (پیش‌فرض `/root/backups/opsbot`) |
| `audit.stuck_op_minutes` | آستانه تشخیص عملیات گیرکرده |

نمونه کامل در `config.example.json` موجود است.

---

## ۴) اجرا

```bash
python bot.py
```

یا با systemd روی لینوکس (فایل `systemd/rebecca-ops-bot.service`):

```bash
sudo cp -r rebecca-ops-bot /opt/rebecca-ops-bot
sudo cp /opt/rebecca-ops-bot/systemd/rebecca-ops-bot.service /etc/systemd/system/
# مسیر WorkingDirectory و ExecStart را در صورت نیاز اصلاح کنید
sudo systemctl daemon-reload
sudo systemctl enable --now rebecca-ops-bot
journalctl -u rebecca-ops-bot -f
```

---

## ۵) دستورهای ربات

| دستور | کار |
|---|---|
| `/audit` | بررسی کامل و نمایش گزارش دسته‌بندی‌شده (🔴 بحرانی / 🟡 هشدار / 🔵 اطلاع) |
| `/check` | بررسی صفر تا صد با بخش‌های جدید «کانفیگ Xray (طبق کد پنل)» و «پنل: دیتابیس، عملیات و اعلان‌ها» + رفع تک‌تک موارد |
| `/paneldiag` | فقط یافته‌های مبتنی بر کد پنل Rebecca (کانفیگ Xray، دیتابیس، عملیات، اعلان‌ها، سرویس‌ها) |
| `/orphans` | یتیم‌ها: هاست/سرویس/Xray باقی‌مانده از نود حذف‌شده |
| `/history` | تاریخچهٔ ایرادها و مدت هرکدام |
| `/errors` | خطاهای واقعی لاگ‌های پنل، نود، Xray و تانل با تعداد تکرار |
| `/heal` | شناسایی و رفع خودکار همه خطاهای شناخته‌شده (با تأیید) + گزارش وضعیت بعد |
| `/status` | خلاصه سریع نودها و تانل‌ها |
| `/nodes` | لیست نودها + ایجنت/Xray هر نود |
| `/ports` | ماتریس پورت‌های Xray خارج و کانفیگ/شنود تانل ایران |
| `/inbounds` | اینباندها و هاست‌های پنل |
| `/phpmyadmin` | بررسی phpMyAdmin داخلی پنل (پورت، مسیر، سرویسها، HTTP محلی/عمومی بدون نمایش رمز) |
| `/outbounds 19` | اوتباندها و قوانین روتینگ نود |
| `/fix` | منوی رفع مشکل با تأیید |
| `/wg` | افزودن نوت WireGuard (متن یا فایل) به نود و روت پورت |
| `/cancel` | لغو عملیات جاری |

---

## ۶) خط فرمان (بدون تلگرام)

```bash
python -m rebecca_bot.cli audit            # گزارش متنی
python -m rebecca_bot.cli audit --json     # گزارش JSON
python -m rebecca_bot.cli errors           # خطاهای لاگ‌ها
python -m rebecca_bot.cli check            # بررسی صفر تا صد + کلید رفع هر مورد
python -m rebecca_bot.cli phpmyadmin     # بررسی phpMyAdmin پنل
python -m rebecca_bot.cli heal             # شناسایی و رفع خودکار
python -m rebecca_bot.cli nodes
python -m rebecca_bot.cli ports
python -m rebecca_bot.cli outbounds 19
python -m rebecca_bot.cli validate-note --file wg.conf
python -m rebecca_bot.cli wg --node 19 --port 1212 --tag wg_1212 --file wg.conf
python -m rebecca_bot.cli fix-safe
python -m rebecca_bot.cli dedupe-tunnel ir1
```

---

## ۷) نکات ایمنی و رفتار پنل

- **حالت کانفیگ نودها:** در پنل Go هر نود یا `default` است (کانفیگ مؤثرش ردیف `xray_config` جدول `xray_config` است و `nodes.xray_config` خالی می‌ماند) یا `custom` (کانفیگ خودش در `nodes.xray_config`). ربات همین قاعده را دقیقاً پیاده می‌کند: اسنپ‌شات، کانفیگ مؤثر هر نود را از master یا کانفیگ اختصاصی می‌سازد و هنگام ذخیرهٔ کانفیگ، حالت نود را هم `custom` می‌کند تا پنل تغییر را نادیده نگیرد.
- **نودهای disabled/limited:** این نودها عمداً غیرفعال‌اند و هشدار «قطع/سرویس خراب» برایشان صادر نمی‌شود (پنل هم آن‌ها را در `status NOT IN ('disabled','limited','deleted')` کنار می‌گذارد). کانفیگ ذخیره‌شده‌شان همچنان برای اعتبارسنجی هاست‌ها حساب می‌شود.
- **اتصال معکوس (Node to Master):** برای نودهایی که `active_direction=reverse` دارند پنل به پورت نود وصل نمی‌شود؛ ربات هم تست پورت را رد می‌کند و ایجنت را با نام سرویس `rebecca-node-<id>` پیدا می‌کند.
- **اسنپ‌شات مقاوم:** ساختار دیتابیس اول از `information_schema` خوانده می‌شود و فقط ستون‌ها/جدول‌های موجود کوئری می‌شوند؛ نبودن جدول‌های اختیاری (مثل `telegram_settings`) کل بررسی را به «پنل در دسترس نیست» تبدیل نمی‌کند و جدول‌های ضروری (`users`, `nodes`, `settings`, `xray_config`) به‌صورت یافتهٔ بحرانی گزارش می‌شوند.
- **چرخش کلید اینباند:** در این نسخه از پنل، ویرایش اینباند (حتی تغییر ساده) ممکن است کلیدهای `encryption/decryption` را عوض کند؛ کاربران باید سابسکریپشن را رفرش کنند. ربات این تغییرات را در گزارش (`recent_action`) نشان می‌دهد.
- **نود حذف‌شده:** ردیف‌های `deleted` در جدول `nodes` باقی می‌مانند؛ مهم این است که سرویس/پردازش متناظرشان روی سرور خاموش باشد. ربات همین را بررسی و رفع می‌کند.
- **تشخیص ایجنت یتیم:** ایجنت `rebecca-node` با پورت گوش‌دادنش (`nodes.port`) به نود فعال نسبت داده می‌شود؛ اگر پورت آن در نودهای فعال نباشد، یتیم محسوب و متوقف می‌شود.
- **بکاپ‌ها:** قبل از هر تغییر کانفیگ، نسخه قبلی هم در `backups/` کنار ربات و هم در `/root/backups/opsbot/` روی سرور نود ذخیره می‌شود.
- **تأیید قبل از تغییر:** در ربات، `/heal` و تمام گزینههای `/fix` ابتدا لیست دقیق تغییرات را نشان میدهند و تنها دکمه تأیید همان لیست تغییرات را اجرا میکند. دکمههای قدیمی بدون مشاهده لیست معتبر نیستند و ربات دوباره لیست را نشان میدهد.
- **عدم دسترسی:** فقط آیدی‌های داخل `allowed_user_ids` پاسخ می‌گیرند.

---

## ۸) ساختار پروژه

```
rebecca-ops-bot/
├── bot.py                    # ربات تلگرام
├── config.json / config.example.json
├── requirements.txt
├── rebecca_bot/
│   ├── config.py             # خواندن و اعتبارسنجی کانفیگ
│   ├── ssh.py                # اجرای دستور/اسکریپت روی سرورها با paramiko
│   ├── remote_probe.py       # جمع‌آوری اطلاعات زنده سرور (ss/ps/systemd/backpack logs)
│   ├── panel.py              # کوئری‌های schema-aware دیتابیس پنل و کانفیگ مؤثر نودها
│   ├── panel_checks.py       # قواعد عیب‌یابی برگرفته از سورس پنل Rebecca (Go)
│   ├── ghosts.py             # تشخیص هاست/سرویس یتیم نودهای حذف‌شده
│   ├── phpmyadmin.py        # بررسی phpMyAdmin داخلی پنل بدون نمایش رمزها
│   ├── runtime.py            # نگاشت نود ↔ ایجنت ↔ Xray و تشخیص یتیم‌ها
│   ├── xray.py               # API زنده (lsi/lso) و اعتبارسنجی کانفیگ
│   ├── wireguard.py          # پارس نوت، ساخت اوتباند، روتینگ، بررسی کلیدها
│   ├── audit.py              # تمام بررسی‌ها و تولید گزارش
│   ├── errors.py             # دسته‌بندی خطاهای لاگ پنل/Xray/تانل
│   ├── heal.py               # رفع خودکار خطاها (تعمیر/rollback کانفیگ، ری‌استارت، ...)
│   ├── fixer.py              # رفع‌های ایمن
│   ├── ops.py                # عملیات سطح بالا (اعمال WG، انتظار برای sync)
│   ├── formatting.py         # قالب‌بندی پیام‌های فارسی تلگرام
│   └── cli.py                # رابط خط فرمان
├── tests/test_wireguard.py
├── tests/test_errors.py
├── tests/test_phpmyadmin.py
├── tests/test_diagnostics.py
├── tests/test_panel_checks.py
├── scripts/
│   ├── install.sh            # نصب یک‌خطی
│   ├── update.sh             # آپدیت یک‌خطی
│   ├── uninstall.sh          # حذف یک‌خطی
│   └── rebecca-ops-bot       # دستور مدیریت (status/logs/restart/audit/...)
└── systemd/rebecca-ops-bot.service
```

## عیب‌یابی سرور و پنل

بررسی کامل (`audit`) علاوه بر لاگ‌ها این موارد را فقط به صورت خواندنی چک می‌کند: دیسک و inode، حافظه، بار CPU، conntrack، همگام بودن ساعت، سرویس‌های failed یا در حال ری‌استارت مکرر، و انقضای گواهی TLS (مسیرهای letsencrypt و `/var/lib/rebecca/certs`). قطع بودن یک سرور بررسی بقیه را متوقف نمی‌کند. خطاهای لاگ قدیمی‌تر از یک ساعت «قدیمی» علامت می‌خورند و باعث رفع خودکار نمی‌شوند.

### بررسی صفر تا صد

در ربات دکمهٔ «🧭 بررسی صفر تا صد و رفع» یا دستور `/check` را بزنید. برای هر ایرادِ قابل رفع یک دکمه نمایش داده می‌شود؛ پیش از اجرا تأیید می‌گیرد و بعد دوباره بررسی می‌کند. در چت AI هم می‌توانید بنویسید «همه چیز را بررسی کن» و سپس «ایراد دیسک را رفع کن».

### پایش خودکار

ربات هر ۱۰ دقیقه بررسی می‌کند و ایراد بحرانیِ جدید را خبر می‌دهد (به `admin_chat_ids` و اگر خالی بود `allowed_user_ids`). فاصله با `audit.monitor_minutes` تنظیم می‌شود و مقدار `0` آن را خاموش می‌کند. هیچ رفعی بدون تأیید اجرا نمی‌شود. برای ایرادهایی که رفع آماده ندارند دکمهٔ «تحلیل با AI» هست (نیاز به کلید API).

### عیب‌یابی حرفه‌ای

- **تست فعال شبکه:** از سرور پنل واقعاً به پورت هر نود وصل می‌شود (DNS، باز بودن پورت، تأخیر)، نه فقط وضعیت ثبت‌شده در دیتابیس.
- **علت اصلی:** وقتی یک سرور یا سرویس بیفتد، علامت‌های وابسته (نود قطع، Xray متوقف، ...) جدا هشدار نمی‌شوند و زیر همان علت اصلی می‌آیند.
- **تاریخچه:** `/history` زمان شروع و مدت هر ایراد را نشان می‌دهد (فایل `incidents.json` کنار `config.json`).
- **هشدار بدون مزاحمت:** پیش از هشدار، ۶۰ ثانیه بعد دوباره بررسی می‌کند و برطرف شدن ایراد را هم خبر می‌دهد.

### درستی نتایج

- هر بررسی اعداد واقعی را نشان می‌دهد (بخش «اندازه‌گیری‌های انجام‌شده»)، پس حالت نرمال هم دیده می‌شود.
- بعد از هر رفع، همان مورد دوباره اندازه‌گیری می‌شود. اگر سرور در آن لحظه قابل اندازه‌گیری نباشد، نتیجه «❓ نامشخص» است نه «برطرف شد».
- سرویس‌های غیرمرتبط (مثل cloud-init) و ساعت در کانتینر خطا حساب نمی‌شوند. وضعیت عمدی را با «🙈 نادیده بگیر» ثبت کنید؛ فهرست و برگرداندنش با `/ignored`.

### امنیت دستیار AI و Xray یتیم

- دستورهای «فقط‌خواندنی» دستیار AI فقط از یک فهرست سخت‌گیرانه می‌گذرند (بدون `date -s`، `ip link set`، `ss -K`، مسیرهای خارج از `/var/log` و `/etc/backpack` و ...). توکن و رمزها پیش از ارسال به سرویس AI پنهان می‌شوند. دکمهٔ «تأیید» دستیار بعد از ۱۵ دقیقه منقضی می‌شود.
- Xray فقط وقتی «یتیم» است که ثابت شود مال Rebecca است (فرزند ایجنت غیرفعال یا در سرویس `rebecca-node*`). Xrayِ x-ui یا سرویس‌های دیگر نه گزارش می‌شود و نه کشته می‌شود. پیش از kill، پردازش دوباره روی خود سرور راستی‌آزمایی می‌شود.

### عیب‌یابی طبق کد پنل Rebecca (`/paneldiag`)

این بررسی‌ها مستقیماً از سورس پنل Rebecca (Go) استخراج شده‌اند تا خطاها با همان قواعد خود پنل فوری پیدا شوند:

- **کانفیگ Xray (master + کانفیگ‌های `custom` نودها):** نبودن inbounds/outbounds، تگ خالی/کاما/تکراری اینباند و اوتباند، پورت نامعتبر یا تکراری، `flow` نامعتبر VLESS (فقط `xtls-rprx-vision` روی TCP+TLS/REALITY)، پسورد Shadowsocks 2022، قواعد REALITY (کلید، serverNames، shortIds)، شبکه/امنیت stream، و قوانین روتینگ به اوتباند/اینباند ناموجود (با درنظرگرفتن تگ‌های API و اوتباندهای اشتراکی). همان پیام‌های `ConfigIssues` پنل در جزئیات می‌آید.
- **گواهی TLS کانفیگ:** فایل‌های `certificateFile`/`keyFile` روی سرور پنل (پنل این فایل‌ها را قبل از ارسال به نود داخل کانفیگ می‌کند): وجود، خوانا بودن، جفت بودن گواهی و کلید، انقضا و نزدیک بودن انقضا.
- **اوتباندهای مدیریت‌شده:** قواعد `tor`/`windscribe`/`psiphon` (SOCKS روی loopback، پورت مجاز، پورت تکراری، یک حساب Windscribe در هر نود).
- **هاست و سرویس:** هاست به تگ ناموجود (شامل هاست‌های غیرفعال)، هاست بدون آدرس/پورت، سرویس بدون هاست (اشتراک خالی)، اتصال `service_hosts` به هاست حذف‌شده.
- **دیتابیس و عملیات:** جدول‌های ضروری/هسته، خالی بودن ردیف `settings`، عملیات `retrying` با خطا، عملیات گیرکردهٔ `running`/`pending`/`retrying` (شامل عملیات سراسری `node_id IS NULL` وقتی نود متصل هست)، و عملیات باز نود حذف‌شده.
- **اعلان‌ها و یکپارچگی:** خطای اشتراک اوتباند، خطای تلگرام/بکاپ/نبود توکن/نبود مقصد بکاپ، خطای وبهوک، و هویت باطل‌شده یا خطای اتصال مدیریتی نود (`node_control_transports`).
- **آستانه‌های منابع:** حافظهٔ ≥۹۵٪ با کمتر از ۱۲۸ مگابایت آزاد و دیسک پر، مطابق `system.ResourceIssues` پنل.

### یتیم‌ها و کانفیگ‌های اشتباه

دکمهٔ «🧹 یتیم‌ها» یا دستور `/orphans`، باقی‌ماندهٔ نودها و Xrayهای حذف‌شده را پیدا می‌کند:

- **هاست یتیم:** هاستی که اینباندش روی هیچ نود فعالی نیست. در اشتراک کاربران می‌آید ولی وصل نمی‌شود و در کلاینت «ناموجود» می‌شود. حذف آن پیش از پاک شدن، بکاپ کامل در خود دیتابیس می‌گیرد (`hosts_opsbot_bak_<زمان>`) و در یک تراکنش انجام می‌شود. بازگردانی: `INSERT INTO hosts SELECT * FROM hosts_opsbot_bak_<زمان>`.
- **سرویس باقی‌مانده نود حذف‌شده:** فایل سرویس خاموشی که پورتش مال هیچ نود فعالی نیست و بعد از ری‌بوت دوباره بالا می‌آید. پیش از حذف از فایل بکاپ در `/root/opsbot-backup` گرفته می‌شود.
- **ایجنت و Xray یتیم** (بخش‌های قبلی).
- ردیف اینباندهای قدیمیِ جدول پنل فقط گزارش می‌شوند و خودکار پاک نمی‌شوند.

اگر کانفیگ حتی یک نود فعال خوانده نشود، هاست‌ها عمداً بررسی نمی‌شوند تا هاست سالم پاک نشود.

### سازگاری با کد اصلی پنل Rebecca (Go)

این بخش‌ها با خواندن مستقیم سورس پنل ساخته و راستی‌آزمایی شده‌اند:

- **پایگاه‌داده:** پنل رسمی هم SQLite و هم MySQL/MariaDB را پشتیبانی می‌کند و نصب بدون انتخاب به SQLite می‌رود. ربات نوع دیتابیس را از `SQLALCHEMY_DATABASE_URL` در `.env` خود پنل تشخیص می‌دهد (رمز هرگز خوانده یا ذخیره نمی‌شود). برای تنظیم دستی در `panel`: `db_backend` (`auto` | `mysql` | `sqlite`)، `sqlite_path` و `env_file`.
- **تست زندهٔ پنل:** از روی خود سرور پنل به `/__rebecca_api/healthz` وصل می‌شود. این آدرس دیتابیس را هم ping می‌کند، پس متن خطایش علت را می‌گوید. پورت و TLS از `UVICORN_*` خوانده می‌شود. وضعیت‌ها: `panel_not_listening`، `panel_unhealthy`، `panel_slow`. برای SQLite اندازهٔ فایل WAL هم بررسی می‌شود.
- **لاگ پنل:** الگوها با قالب واقعی `[Component] LEVEL message` و پیام‌های واقعی پنل هم‌خوان شدند (بررسی سلامت نودها، رها کردن نود، ثبت مصرف، تمدید گواهی، قفل دیتابیس، panic).
- **وضعیت نود:** `connecting` حالت گذراست و هشدار (نه قطعی) محسوب می‌شود. `disabled`، `limited` و `deleted` عمداً بررسی نمی‌شوند.
- **ایجنت نود:** فقط خودِ فایل اجرایی `rebecca-node` ایجنت حساب می‌شود، نه هر دستوری که اسمش را داشته باشد. پورت نود از `.env` پوشهٔ برنامه خوانده می‌شود.

### MySQL / MariaDB

- ربات اول با `mysql` به‌عنوان root روی سوکت وصل می‌شود (همان روشی که نصب‌کنندهٔ پنل استفاده می‌کند). اگر رد شد (root رمز دارد یا دیتابیس روی سرور دیگری است)، خودکار با کاربر دیتابیس خود پنل از `.env` ادامه می‌دهد. رمز فقط روی سرور پنل و در `MYSQL_PWD` استفاده می‌شود و هرگز به ربات برنمی‌گردد. برای ثابت کردن روش: `panel.db_auth` = `socket` یا `env`.
- پر شدن اتصال‌های دیتابیس (`db_connections_high`) و بزرگ شدن binary log (`db_binlog_large`) هم بررسی می‌شود.

### پورت پنل

پورت سلامت‌سنج حدس زده نمی‌شود. ربات همان قاعدهٔ خود پنل را دنبال می‌کند: `REBECCA_GATEWAY_ADDR`، سپس `UVICORN_HOST`/`UVICORN_PORT`؛ اول از محیط پروسهٔ در حال اجرا (مثل `Environment=` در systemd) و بعد از `.env` (با پشتیبانی از `export` و اولین تکرار کلید). اگر آن پورت جواب نداد، پورت‌هایی را امتحان می‌کند که پروسه واقعاً رویشان گوش می‌دهد. «پنل پاسخ نمی‌دهد» فقط وقتی اعلام می‌شود که سرویس روشن باشد و روی هیچ‌کدام جواب ندهد. پورت و نتیجه همیشه در بخش «اندازه‌گیری‌ها» دیده می‌شود.
