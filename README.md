# MiniMail

یک سامانه ایمیل ساده با سوکت‌های TCP و UDP، سرور نام مستقل (DNS RFC 1035)، انتقال فایل پیوست با بررسی `SHA-256` و آزمایش عملکرد روی Docker.

## ساختار مخزن

```text
minimail/
├── docker-compose.yml       # اجرای هماهنگ nameserver، mail-a، mail-b، reference و client
├── zones.txt                # رکوردهای MX و A دامنه‌های a.test، b.test و c.test (TTL = 30)
├── README.md                # راهنمای نصب، اجرا، استفاده و تست‌ها
├── nameserver/              # سرور DNS مستقل روی پورت 53/udp + Dockerfile
├── mailserver/              # سرور ایمیل روی پورت 2525/tcp + Dockerfile
│   ├── __main__.py          # نقطه شروع سرور و خواندن تنظیمات از متغیرهای محیطی
│   ├── protocol.py          # فریم‌بندی ۴ بایتی طول + JSON و توابع ارسال/دریافت فایل
│   ├── storage.py           # ذخیره‌سازی SQLite، هش رمز (PBKDF2 + salt) و بررسی تکراری بودن msg_id
│   ├── dns_client.py        # کلاینت UDP DNS با کش TTL، تایم‌اوت ۱ ثانیه و ۳ تلاش مجدد
│   ├── relay.py             # ارسال ایمیل بین دامنه‌ها با HELLO و RELAY (بدون صف)
│   └── server.py            # سرور TCP چندنخی
├── client/                  # کلاینت خط فرمان تعاملی + Dockerfile
├── tests/                   # تست‌های خودکار بخش‌های ۱ تا ۳ و بنچمارک بخش ۴
└── results/                 # لاگ‌ها، results.csv، capture.pcap و گزارش نهایی report.pdf
```

## پیش‌نیازها و اجرا در Docker

برای اجرای کامل سامانه به **Docker Desktop** (در حالت `Engine running`) و **Python 3.10+** نیاز دارید. فایل ایمیج سرور مرجع (`minimail-reference-1.0.tar.gz`) باید کنار پروژه باشد تا در Docker بارگذاری شود (این فایل در مخزن گیت قرار ندارد).

### ۱. بارگذاری ایمیج سرور مرجع درس
```powershell
docker load -i minimail-reference-1.0.tar.gz
```

### ۲. ساخت و اجرای سرویس‌ها
```powershell
docker compose up --build -d
```

### ۳. بررسی وضعیت کانتینرها
```powershell
docker compose ps
```
باید ۴ سرویس زیر در حالت `Up` باشند:

| سرویس | دامنه | IP داخلی | پورت روی میزبان | توضیح |
| :--- | :--- | :--- | :--- | :--- |
| `minimail-nameserver` | ندارد | `10.0.0.10:53/udp` | ندارد (داخلی) | پاسخ به رکوردهای `A` و `MX` از `zones.txt` |
| `minimail-mail-a` | `a.test` | `10.0.0.2:2525/tcp` | `25251` | سرور ایمیل اول (دارای `NET_ADMIN`) |
| `minimail-mail-b` | `b.test` | `10.0.0.3:2525/tcp` | `25252` | سرور ایمیل دوم (دارای `NET_ADMIN`) |
| `minimail-reference` | `c.test` | `10.0.0.4:2525/tcp` | `25253` | سرور مرجع درس (حساب‌های پیش‌فرض `carol:carol-pass` و `dave:dave-pass`) |

### ۴. مشاهده لاگ‌ها و مدیریت کانتینرها
```powershell
# مشاهده زنده لاگ‌ها
docker compose logs -f reference mail-a mail-b nameserver

# خاموش کردن سرویس‌ها
docker compose down

# خاموش کردن همراه با پاک کردن دیتابیس و ولوم‌ها (شروع کاملاً تمیز)
docker compose down -v
```

## نحوه استفاده از کلاینت

### اجرای کلاینت روی سیستم میزبان (پیشنهادی برای ارسال فایل پیوست)
* اتصال به `a.test`:
  ```powershell
  python -m client --host 127.0.0.1 --port 25251
  ```
* اتصال به `b.test`:
  ```powershell
  python -m client --host 127.0.0.1 --port 25252
  ```
* اتصال به `c.test` (سرور مرجع):
  ```powershell
  python -m client --host 127.0.0.1 --port 25253
  ```

### اجرای کلاینت داخل شبکه Docker
```powershell
docker compose run --rm client --host 10.0.0.2 --port 2525
```

### دستورات داخل محیط `minimail>`
* `register <user> <password>` : ساخت حساب جدید (قبل از ورود)
* `login <user> <password>` : ورود به حساب روی اتصال فعلی
* `send <to> <subject> <body> [--attach <path> ...]` : ارسال ایمیل متنی یا همراه پیوست
* `resend` : ارسال مجدد آخرین ایمیل ناموفق `451` با حفظ همان `msg_id`
* `list` : نمایش فهرست ایمیل‌های دریافتی (بدون تغییر وضعیت `read`)
* `fetch <msg_id> [--out <dir>]` : خواندن کامل ایمیل و دانلود پیوست‌ها (وضعیت `read` را `true` می‌کند)
* `delete <msg_id>` : حذف ایمیل از صندوق کاربر واردشده
* `reconnect` : باز کردن اتصال TCP تازه
* `quit` : خروج از سرور و بستن اتصال

نکته برای ویندوز: هنگام استفاده از `--attach` داخل `minimail>` از مسیر نسبی (مثل `--attach sample.txt`) یا اسلش روبه‌جلو (مثل `D:/path/file.bin`) استفاده کنید تا `shlex` کاراکتر `\` را حذف نکند.

### مثال سریع ارسال بین‌دامنه‌ای
```text
# روی سرور b.test (پورت 25252)
register bob bob456
quit

# روی سرور a.test (پورت 25251)
register alice alice123
login alice alice123
send bob@b.test "Cross Domain" "Hello Bob" --attach sample.txt
send carol@c.test "Interop Test" "Hello Carol" --attach sample.txt
quit
```

## اجرای تست‌ها

### ۱. تست‌های خودکار بخش‌های ۱ تا ۳ (۱۴ تست)
```powershell
python -m unittest discover -s tests -v
```
این مجموعه فریم‌بندی تکه-تکه و پشت‌سرهم TCP، احراز هویت و ماندگاری SQLite، هم‌زمانی بیش از ۵ کلاینت، کش TTL و خطاهای DNS، ارسال بین‌دامنه‌ای و خطاهای `409`/`451`/`550`، انتقال فایل `1 MiB` با بررسی `SHA-256`، تایم‌اوت ۱۰ ثانیه و قطع ارتباط وسط ارسال را بررسی می‌کند.

### ۲. تست سرور DNS با `dig`
در PowerShell ویندوز، `@10.0.0.10` را داخل کوتیشن بگذارید (در bash لینوکس بدون کوتیشن هم کار می‌کند):
```powershell
docker exec minimail-mail-a dig '@10.0.0.10' -p 53 b.test MX
docker exec minimail-mail-a dig '@10.0.0.10' -p 53 mail.b.test A
docker exec minimail-mail-a dig '@10.0.0.10' -p 53 c.test MX
docker exec minimail-mail-a dig '@10.0.0.10' -p 53 unknown.test MX
```

### ۳. آزمایش بخش ۴ (انتقال `1 MiB` در حالت عادی و با `1% packet loss`)

الف) انتقال در حالت عادی و ثبت سطر اول در `results/results.csv`:
```powershell
python -m tests.benchmark_phase4 --mode docker --host-a 127.0.0.1 --port-a 25251 --host-b 127.0.0.1 --port-b 25252 --domain-b b.test --csv results/results.csv
```

ب) بررسی نام کارت شبکه (معمولاً `eth0`) و شروع ضبط ترافیک در یک ترمینال جدا:
```powershell
docker exec minimail-mail-a ip addr
docker exec -it minimail-mail-a tcpdump -i eth0 -w /tmp/capture.pcap
```

ج) اعمال `10ms delay` و `1% packet loss` فقط روی `egress` سرورهای خودتان (نه `reference`):
```powershell
docker exec minimail-mail-a tc qdisc add dev eth0 root netem delay 10ms loss 1%
docker exec minimail-mail-b tc qdisc add dev eth0 root netem delay 10ms loss 1%
```

د) اجرای مجدد بنچمارک `1 MiB` (برای ثبت اثر Packet Loss):
```powershell
python -m tests.benchmark_phase4 --mode docker --host-a 127.0.0.1 --port-a 25251 --host-b 127.0.0.1 --port-b 25252 --domain-b b.test --csv results/results.csv
```

ه) توقف `tcpdump` با `Ctrl+C` در ترمینال دوم، کپی کردن فایل ضبط‌شده و حذف تنظیمات `tc`:
```powershell
docker cp minimail-mail-a:/tmp/capture.pcap results/capture.pcap
docker exec minimail-mail-a tc qdisc del dev eth0 root
docker exec minimail-mail-b tc qdisc del dev eth0 root
```

و) ذخیره لاگ کانتینرها:
```powershell
docker compose logs --no-color nameserver > results/nameserver.log
docker compose logs --no-color mail-a > results/mail-a.log
docker compose logs --no-color mail-b > results/mail-b.log
docker compose logs --no-color reference > results/reference.log
```

## فایل‌های خروجی در پوشه `results/`

* `unit_tests.log`: خروجی اجرای ۱۴ تست خودکار بخش‌های ۱ تا ۳
* `nameserver.log`، `mail-a.log`، `mail-b.log` و `reference.log`: لاگ‌های اجرای Docker و تست سازگاری با سرور مرجع
* `results.csv`: زمان و نتیجه انتقال فایل `1 MiB` در حالت عادی، حالت با اختلال `10ms + 1% loss` و حالت قطعی
* `capture.pcap`: فایل ضبط‌شده با `tcpdump` برای بررسی پرس‌وجوی DNS، ارتباط کامل TCP و `TCP Fast Retransmission` در Wireshark
* `report.pdf`: گزارش شبکه ۳ صفحه‌ای شامل معماری، محل اعمال `tc`، شماره بسته‌ها و مقایسه عملکرد

## وضعیت پیاده‌سازی بخش‌ها

تمام بخش‌های ۱ تا ۴ طبق قرارداد پروتکل پروژه پیاده‌سازی و آزمایش شده‌اند و بخش پیاده‌سازی‌نشده‌ای باقی نمانده است.

## تقسیم وظایف اعضای تیم

* **مانی مظاهری پور کلهرودی (سرگروه):** پیاده‌سازی هسته سرور ایمیل (`mailserver/protocol.py`، `storage.py`، `server.py`، `__main__.py`)، پیکربندی `.gitattributes`، تست‌های بخش اول (`tests/test_phase1.py`)، اجرای کامل سامانه در Docker، ثبت لاگ‌ها و `results.csv`، ضبط `capture.pcap`، تحلیل در Wireshark، نوشتن گزارش نهایی (`results/report.pdf`) و آماده‌سازی تحویل نهایی مخزن و `README.md`.
* **فراز نوری نیا:** پیاده‌سازی کلاینت خط فرمان (`client/__main__.py`)، فایل رکوردهای DNS (`zones.txt`)، سرور نام RFC 1035 (`nameserver/__main__.py`)، کلاینت DNS با کش TTL (`mailserver/dns_client.py`)، نوشتن Dockerfile سرویس‌ها و فایل `docker-compose.yml`.
* **فاطمه کمالی پناه:** پیاده‌سازی ارسال ایمیل بین دامنه‌ها (`mailserver/relay.py`)، تست‌های یکپارچه‌سازی بخش دوم و سوم (`tests/test_phase2.py`، `tests/test_phase3.py`) و اسکریپت بنچمارک بخش چهارم (`tests/benchmark_phase4.py`).
