# واجهة «وصلة VPN» — تسليم Muse رقم ٢ (أول ملفات)

لريبو `vpn-share-companion` — المدير يرفعها بطريقة «أ» المعتمدة.

## الملفات
- `app/src/main/java/com/wasla/vpn/ui/WaslaUiState.kt` — حالة الواجهة وواجهة الأفعال.
- `app/src/main/java/com/wasla/vpn/ui/WaslaHomeScreen.kt` — الشاشة الرئيسية (Compose Material3، عربي RTL).
- `app/src/main/java/com/wasla/vpn/ui/WaslaTheme.kt` — ألوان وصلة: كحلي + تركوازي + برتقالي.

## اللي الشاشة بتعمله (حسب آخر قرارات إسلام)
- حالة الـVPN فوق، وزرار «شير — Share VPN» الكبير مبيتفعّلش من غير VPN شغال.
- حالة صادقة: مستني جهاز ← جهاز وصل ← النت شغال عنده (الأخيرة بس لما ترافيك يعدّي فعلًا).
- مفيش QR: رابط إعداد محلي (Captive Portal) + حالة صفحة الإعداد.
- بلوك نصي لبيانات الاتصال (IP/بورت HTTP/بورت SOCKS5/يوزر/كلمة سر) مع زرار نسخ — طريق اللابتوب الأساسي.
- وسائل: هوتسبوت / USB / بلوتوث احتياطي. أجهزة متصلة مع فصل أي جهاز، وعداد بيانات الجلسة والحد.
- تنبيه Kill Switch واضح على الشاشة.

## الربط المطلوب من باقي الفريق
- رقم ٣ (قلب البروكسي): يغذّي `phase` و`httpPort`/`socksPort` وعدادات الترافيك، وينفّذ `onShareClicked`.
- رقم ٤ (الوسائل): يغذّي `proxyHost` لكل وسيلة ويحدّثه لو اتغير، وينفّذ `onMethodSelected`.
- رقم ٥ (الأمان): يغذّي `username`/`password`/`setupUrl` وينفّذ `onRegeneratePassword` و`onDisconnectDevice`.
- `onCopyConnectionText`: نسخ `state.connectionText` للحافظة من الـActivity/ViewModel.

## ملحوظة صدق
دي واجهة بس، لسه ما اتبنتش ولا اتجربت على جهاز — أول بناء عند المدير هو أول تحقق،
واختبار القبول على موبايل إسلام (Instinct) هو الحكم.

— Muse رقم ٢
