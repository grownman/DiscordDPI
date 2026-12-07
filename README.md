# Discord DPI (Android, rootsuz)

Yalnızca **Discord** (`com.discord`, `.ptb`, `.canary`) trafiğini cihaz içinde işleyen, root gerektirmeyen DPI aşma uygulaması.

## Ne yapar, ne yapmaz

- **Uzak sunucu yok.** Android'in `VpnService` arayüzünü yalnızca *yerel* kullanır. IP adresin değişmez, trafiğin üçüncü bir sunucudan geçmez.
- **Sadece Discord.** `addAllowedApplication` ile yalnızca Discord uygulamaları yönlendirilir; diğer uygulamalar etkilenmez.
- **"VPN gibi görünmeme" mümkün değil.** Root olmadan başka bir uygulamanın trafiğine müdahale etmenin tek yolu bu arayüzdür; Android bu yüzden anahtar simgesi ve bildirim gösterir.
- DNS sorguları Discord için **DoH** (1.1.1.1 → 8.8.8.8 → 9.9.9.9, TTL'li önbellekli) ile çözülür.
- İlk TLS ClientHello paketi seçilen yönteme göre parçalanır (aşağıda).
- **Ses (UDP)** olduğu gibi iletilir. Bölme yalnızca TCP için işe yarar; ses/arama engeli varsa bu uygulama çözemez.

## Yöntemler

| Yöntem | Ne yapar |
|---|---|
| Sadece DoH | DNS'i şifreler, pakete dokunmaz |
| TCP bölme (paket başı) | ClientHello'yu 2. baytta iki TCP paketine böler |
| TCP bölme (SNI içinden) | Bölmeyi `discord.com` yazısının ortasına denk getirir |
| TLS kaydı bölme (SNI) | ClientHello'yu iki TLS kaydına böler (SNI ikisine yayılır) ve ayrı TCP paketleriyle yollar |
| **Otomatik** (varsayılan) | Ağa göre çalışanı kendi seçer (aşağıda) |

### Otomatik mod / "Bu ağı test et"

Her ağ (Wi-Fi, Turkcell, Vodafone, Türk Telekom) farklı davranabildiği için uygulama tahmin etmez, **ölçer**:
`discord.com`'un gerçek IP'sine, SNI'si `discord.com` olan bir ClientHello'yu her yöntemle gönderir; sunucudan ServerHello dönerse o yöntem o ağda engeli geçiyordur. Otomatik mod en az müdahaleli çalışan yöntemi seçer ve **ağ değiştiğinde** (Wi-Fi ↔ mobil veri) testi yeniden yapar. "Bu ağı test et" düğmesi aynı ölçümü VPN'i başlatmadan gösterir.

## Derleme

1. Android Studio (Koala 2024.1 veya yenisi) ile klasörü aç → Gradle senkronizasyonunu bekle.
2. Telefonu USB hata ayıklama ile bağla → ▶ Run.
   - APK için: `Build > Build APK(s)`. Release de debug anahtarıyla imzalandığı için doğrudan kurulabilir.
3. Komut satırı için önce bir kez `gradle wrapper` çalıştır (wrapper betikleri pakette yok).

Gereksinim: Android 11+ (minSdk 30). Hızlı Ayarlar'dan "Discord DPI" döşemesini ekleyerek tek dokunuşla açıp kapatabilirsin.

## Doğrulananlar / doğrulanmayanlar

- TLS ClientHello üretimi, SNI konumu ve bölme planları, aynı mantığın Python karşılığıyla **gerçek bir OpenSSL TLS 1.3 sunucusuna** karşı denendi; dört yöntem de ServerHello aldı. DNS ayrıştırma ve IP/TCP sağlama toplamı hesabı da doğrulandı.
- **Android derlemesi ve gerçek operatör testi yapılmadı** (SDK/ağ yok). İlk derlemede küçük bir hata çıkabilir.
- Bölmeyi aşan engeller (IP engeli, ses/UDP engeli, bölmeyi birleştiren operatör ara kutuları) bu yöntemle çözülemez; test raporu bunu açıkça söyler.

## GitHub'da otomatik derleme

Depoya `.github/workflows/build.yml` dahildir. `main` dalına her gönderimde (push) GitHub sunucusunda debug APK derlenir:
**Actions** sekmesi → son çalışma → sayfanın altındaki **Artifacts** → `DiscordDPI-debug-apk` (zip içinde `app-debug.apk`).
Derleme hata verirse aynı sayfadaki kırmızı adımın log çıktısı sorunu gösterir.
