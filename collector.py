import requests
import re

SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/IranianCypherpunks/sub/main/config"
]

def main():
    final_configs = []
    # جستجوی کلی برای تمام لینک‌های vless
    pattern = r"vless://[^\n\r]+"
    
    for url in SOURCES:
        try:
            response = requests.get(url, timeout=15)
            if response.status_code == 200:
                # استخراج تمام کانفیگ‌های vless
                found = re.findall(pattern, response.text)
                
                # فیلتر کردن: فقط مواردی که پورت 40443 دارند
                for config in found:
                    if ":40443" in config:
                        final_configs.append(config.strip())
        except Exception as e:
            print(f"Error: {e}")

    # حذف تکراری‌ها
    unique_configs = list(set(final_configs))
    
    # ذخیره در فایل
    with open("output.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(unique_configs))
    
    print(f"عملیات تمام شد. تعداد {len(unique_configs)} کانفیگ پیدا شد.")

if __name__ == "__main__":
    main()
