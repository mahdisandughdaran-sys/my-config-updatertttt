# جمع‌کنندهٔ چندپروتکلی کانفیگ

هر ۸ ساعت فیدهای عمومی خوانده می‌شوند، لینک‌های خراب و آدرس‌های خصوصی دور ریخته می‌شوند، تکراری‌ها با اثرانگشت پروتکل/میزبان/پورت/ترنسپورت یکی می‌شوند و خروجی به تفکیک نوع ساخته می‌شود.

اگر در یک اجرا منبع‌ها در دسترس نباشند یا نتیجه از حد منطقی کوچک‌تر باشد، فایل‌های قبلی پاک نمی‌شوند.

## لینک سابسکریپشن

همهٔ پروتکل‌ها، متن ساده (برای v2rayNG، MahsaNG، Hiddify، Nekobox، Streisand):

```
https://raw.githubusercontent.com/mahdisandughdaran-sys/my-config-updatertttt/main/output.txt
```

همان لیست به صورت base64:

```
https://raw.githubusercontent.com/mahdisandughdaran-sys/my-config-updatertttt/main/output.b64.txt
```

نسخهٔ Decoy222 برای PattNG / PattN. هر ۸ ساعت همراه ساب اصلی تازه می‌شود و `output.txt` را عوض نمی‌کند. فقط `vless` و `trojan` و `vmess` قابل‌استفاده با Decoy222 می‌مانند و پارامتر `dialMode=Decoy222.auto.chatgpt.com` می‌گیرند. `ss`، `ssr`، `hysteria`، `hysteria2`، `tuic`، `wireguard` و ترنسپورت‌های `kcp` و `quic` و `udp` از همین فایل حذف شده‌اند:

```
https://raw.githubusercontent.com/mahdisandughdaran-sys/my-config-updatertttt/main/decoy222.txt
```

فایل قدیمی `output.txt` دیگر فقط VLESS روی پورت ۴۰۴۴۳ نیست. آن فیلتر هنوز جدا نگه داشته شده است.

## به تفکیک پروتکل

| نوع | لینک |
| --- | --- |
| VLESS | `protocols/vless.txt` |
| VLESS پورت 40443 | `protocols/vless-40443.txt` |
| VMess | `protocols/vmess.txt` |
| Trojan | `protocols/trojan.txt` |
| Shadowsocks | `protocols/shadowsocks.txt` |
| ShadowsocksR | `protocols/shadowsocksr.txt` |
| Hysteria2 | `protocols/hysteria2.txt` |
| Hysteria | `protocols/hysteria.txt` |
| TUIC | `protocols/tuic.txt` |
| WireGuard | `protocols/wireguard.txt` |
| سایر | `protocols/other.txt` |

پیشوند خام:

```
https://raw.githubusercontent.com/mahdisandughdaran-sys/my-config-updatertttt/main/
```

## منابع MahsaNG

همان مخزن عمومی که کلاینت [MahsaNG](https://play.google.com/store/apps/details?id=com.MahsaNet.MahsaNG) برای کانفیگ رایگان استفاده می‌کند: [mahsanet/MahsaFreeConfig](https://github.com/mahsanet/MahsaFreeConfig).

- ساب‌های اپراتوری `mci/sub_*.txt` و `mtn/sub_*.txt` و `segment/test_sub.txt` بیس۶۴ معمولی هستند و به استخر لینک‌ها اضافه می‌شوند.
- `app/sub.txt` و `app/wireguard.txt` با فرمت خود کلاینت رمز شده‌اند تا کانفیگ اهدایی به شکل لینک خام پخش نشود. این دو فقط آینه می‌شوند و رمزگشایی نمی‌شوند.
- پروفایل‌های Fragment و WARP و UDP noise به صورت JSON اصلی در `mahsang/profiles/` کپی می‌شوند.

آینهٔ خام:

```
mahsang/subscriptions/app-sub.txt
mahsang/subscriptions/wireguard.txt
mahsang/subscriptions/mci-1.txt … mci-4.txt
mahsang/subscriptions/mtn-1.txt … mtn-4.txt
mahsang/subscriptions/segment-test.txt
mahsang/profiles/
```

## بقیهٔ منابع

فهرست کامل و وزن هر منبع در [sources.json](sources.json) است. از جمله:

- morpheusadam (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard, verified, Iran)
- barry-far به تفکیک پروتکل، از جمله SSR
- mahdibland به صورت متن و Clash YAML
- SoliSpirit، MatinGhanbari، TelegramV2rayCollector، Pawdroid، ALIILAPRO، freefq، 3inker

لینک‌های Clash و خروجی Xray که لینک اشتراکی نیستند، در صورت امکان به URI تبدیل می‌شوند. آدرس loopback، خصوصی، link-local و documentation دور ریخته می‌شود.

آمار آخرین اجرا در [report.json](report.json) است.

## اجرا محلی

```bash
pip install -r requirements.txt
python collector.py --check
python collector.py
```
