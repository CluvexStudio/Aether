# Aether VPN برای Android

کلاینت اندرویدی مبتنی بر هسته Rust خود Aether و سرویس استاندارد Android VPN است.

## معماری

- Kotlin و Jetpack Compose برای رابط کاربری
- `VpnService` با تأیید مجوز توسط Android
- FFI هسته Rust از طریق JNI؛ SOCKS5 روی `127.0.0.1:1819`
- `hev-socks5-tunnel` برای تبدیل TUN به SOCKS5 (TCP و UDP)
- مسیر پیش‌فرض IPv4 و IPv6 به رابط TUN؛ خود برنامه از VPN مستثنا می‌شود تا اتصال هسته به اینترنت وارد حلقه نشود
- پیش‌بررسی اتصال SOCKS5 قبل از ایجاد رابط VPN برای جلوگیری از قطع اینترنت در صورت آماده‌نشدن تونل

## ساخت

نیازمندی‌ها: JDK 17، Android SDK 35، NDK 27.2.12479018، CMake 3.22.1، Rust stable و `cargo-ndk`.

```bash
cargo install cargo-ndk --locked
export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
bash android-vpn/scripts/build-native.sh
cd android-vpn
gradle assembleDebug
```

خروجی برای ABI برابر `arm64-v8a` ساخته می‌شود. منبع TUN-to-SOCKS از مخزن رسمی hev در commit ثابت `7e0a318bb157b25f660fdf5477b8e89a13097065` دریافت می‌شود.

## نکته‌های عملیاتی

- در اولین اتصال، Android مجوز VPN را نمایش می‌دهد.
- سرویس VPN به‌صورت foreground اجرا می‌شود و اعلان دائمی دارد.
- ابتدا هسته Aether راه‌اندازی و از طریق SOCKS5 آزمایش می‌شود؛ پس از موفقیت، TUN و موتور hev فعال می‌شوند.
- اگر هسته در مهلت راه‌اندازی قابل استفاده نشود، رابط VPN ایجاد نمی‌شود تا اینترنت دستگاه بی‌دلیل مسدود نشود.
- این build فعلاً فقط arm64-v8a را بسته‌بندی می‌کند.
- این APK با کلید debug اندروید امضا می‌شود؛ برای انتشار عمومی باید کلید release اختصاصی و سیاست نگهداری امن آن تعریف شود.

## وضعیت آزمون

ساخت APK در GitHub Actions انجام می‌شود. موفقیت کامپایل به‌تنهایی جایگزین آزمون روی دستگاه واقعی و شبکه‌های مختلف نیست؛ DNS، UDP/QUIC، IPv6، قطع و وصل شبکه و مصرف باتری باید روی دستگاه بررسی شوند.

## اعتبارسنجی آخرین ساخت

Workflow باید روی آخرین commit شاخه `android-vpn-app` اجرا شود. اعتبار APK فقط زمانی تأیید می‌شود که هر سه کتابخانه `libaether.so`، `libaether_jni.so` و `libhev-socks5-tunnel.so` در APK با ABI برابر `arm64-v8a` موجود باشند.
