import re
import socket
import requests
from concurrent.futures import ThreadPoolExecutor

# لیست منابع معتبری که کانفیگ‌ها را به صورت خام (Raw) آپدیت می‌کنند
SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/IranianCypherpunks/sub/main/config",
    "https://raw.githubusercontent.com/Mahdi0024/v2ray-collector/main/sub/mix.txt",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-v2ray-collector/main/protocols/vless"
]

def extract_vless_configs(text):
    # رجکس دقیق برای پیدا کردن کانفیگ‌های VLESS با پورت 40443
    pattern = r"vless://[a-zA-Z0-9-]+@[^:]+:40443\?[^\s#]+#[^\s]*"
    return re.findall(pattern, text)

def check_tcp(ip_or_host, port=40443, timeout=3):
    """بررسی باز بودن پورت و زنده بودن سرور"""
    try:
        socket.setdefaulttimeout(timeout)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((ip_or_host, port))
        return True
    except Exception:
        return False

def process_config(config):
    try:
        # استخراج آی‌پد یا هوست از داخل کانفیگ برای تست پینگ
        # ساختار: vless://uuid@host:40443...
        parts = config.split('@')[1]
        host = parts.split(':')[0]
        
        if check_tcp(host, 40443):
            return config
    except Exception:
        pass
    return None

def main():
    print("شروع جمع‌آوری کانفیگ‌ها...")
    raw_configs = []
    
    # ۱. دانلود کانفیگ‌ها از منابع
    for url in SOURCES:
        try:
            response = requests.get(url, timeout=10)
            if response.status_code == 200:
                configs = extract_vless_configs(response.text)
                raw_configs.extend(configs)
        except Exception as e:
            print(f"خطا در دریافت اطلاعات از {url}: {e}")

    # حذف تکراری‌ها
    unique_configs = list(set(raw_configs))
    print(f"تعداد {len(unique_configs)} کانفیگ منحصر به فرد روی پورت 40443 پیدا شد.")

    # ۲. تست زنده بودن کانفیگ‌ها به صورت همزمان (Multi-threading)
    print("در حال تست کانفیگ‌ها...")
    working_configs = []
    with ThreadPoolExecutor(max_workers=50) as executor:
        results = executor.map(process_config, unique_configs)
        for res in results:
            if res:
                working_configs.append(res)

    # ۳. ذخیره کانفیگ‌های سالم در فایل output.txt
    with open("output.txt", "w", encoding="utf-8") as f:
        for config in working_configs:
            f.write(config + "\n")
            
    print(f"عملیات با موفقیت پایان یافت. {len(working_configs)} کانفیگ سالم ذخیره شد.")

if __name__ == "__main__":
    main()
