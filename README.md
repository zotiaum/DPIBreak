# dpibreak — yerel DPI aşma aracı

Harici VPN sunucusu kullanmadan, yalnızca bu bilgisayarda çalışan bir DPI
(Deep Packet Inspection) aşma ve yerel proxy aracı. Go ile yazılmıştır.

## Ne yapar

1. **SNI parçalama.** Çıkan TLS ClientHello kayıtları, alan adının ortasından
   bölünerek birden fazla TLS record'a dağıtılır. RFC 8446 §5.1 handshake
   mesajının record'lar arasında bölünmesine izin verir; dolayısıyla sunucu
   parçaları birleştirip standart bir ClientHello görür, el sıkışma transcript
   hash'i, sertifika doğrulaması ve uçtan uca şifreleme bozulmaz. Ama tek bir
   record içinde alan adı artık okunamaz.
2. **DNS sızıntısı önleme.** Yerel DNS sunucusu (varsayılan
   `127.0.0.1:5354`) tüm sorguları DNS over HTTPS (RFC 8484) üzerinden
   Cloudflare/Google'a taşır. Açık metin DNS sorgusu ağa çıkmaz.
3. **Sistem geneli yakalama.** Windows'ta WinDivert sürücüsü üzerinden
   bütün sistem trafiği yakalanır: DNS sorguları yerel çözümleyiciye
   yönlendirilir, QUIC (UDP/443) engellenir (tarayıcı TCP'ye düşer) ve
   ClientHello taşıyan TCP segmentleri SNI alanı parçalanacak şekilde
   yeniden segmentlenir. Böylece proxy ayarlarını yok sayan uygulamalar
   (Discord masaüstü istemcisi dahil) de kapsama girer.
4. **Arayüz.** Sistem tepsisi ikonunda yalnızca **Başlat** / **Durdur**
   seçenekleri; ayrıca `-console` ile minimal konsol arayüzü.

## Derleme

```powershell
go build -ldflags "-s -w" -o dpibreak.exe ./cmd/dpibreak
```

Windows dışında yalnızca proxy ve DoH bileşenleri çalışır (WinDivert
Windows'a özgüdür).

## Çalıştırma

Tepsi ikonu ile (varsayılan):

```powershell
.\dpibreak.exe
```

Konsol modu:

```powershell
.\dpibreak.exe -console
```

Konsol komutları: `baslat`, `durdur`, `durum`, `coz <alan>`, `cik`.

### Seçenekler

| Seçenek | Varsayılan | Açıklama |
|---|---|---|
| `-mode` | `auto` | `auto`, `proxy` veya `system` |
| `-proxy` | `127.0.0.1:8890` | Yerel proxy adresi |
| `-dns` | `127.0.0.1:5354` | Yerel DNS çözümleyici adresi |
| `-frag` | `4` | ClientHello'nun bölüneceği TLS record sayısı |
| `-system-proxy` | `true` | Windows sistem proxy'sini aç/kapat |
| `-console` | `false` | Tepsi olmadan konsol modu |
| `-autostart` | `true` | Başlangıçta otomatik başlat |
| `-check <alan>` | — | Alan adını DoH ile çöz ve çık |
| `-v` | `false` | Ayrıntılı log |

Varsayılan yerel DNS portu `127.0.0.1:5354` olarak ayarlanmıştır. Portu değiştirmek için `-dns 127.0.0.1:PORT` kullanabilirsiniz.

## WinDivert kurulumu (sistem geneli mod)

Sistem geneli mod için WinDivert sürücüsü gerekir:

1. **Yönetici** PowerShell/CMD açın.
2. WinDivert 2.2.2 paketini indirin: <https://reqrypt.org/windivert.html>
   (aşağıdaki betik bunu otomatik yapar).
3. `x64\WinDivert.dll` ve `x64\sys\WinDivert64.sys` dosyalarını
   `dpibreak.exe` ile aynı klasöre kopyalayın.
4. Sürücüyü kurun:

```powershell
sc.exe create WinDivert type= kernel binPath= "C:\...\WinDivert64.sys" depend= "WinDivertNetwork"
sc.exe start WinDivert
```

Betik: `scripts\install-windivert.ps1`

> **Not:** Bazı antivirüs ürünleri WinDivert'i "paket yakalama aracı" olarak
> işaretleyip karantinaya alabilir. Bu, WinDivert'in bilinen bir yan etkisidir;
> dosyayı güvenilir listeden çıkarmanız gerekebilir.

## Discord kullanımı

* **Masaüstü istemcisi:** sistem geneli mod açıkken Discord'un TCP trafiği
  WinDivert üzerinden parçalanır; sesli kanallar için Discord'un UDP ses
  trafiği doğrudan gider (DPI genellikle UDP'yi SNI'ye göre engellemez).
* **Tarayıcı:** sistem proxy'si açıldığı için tarayıcı yerel proxy üzerinden
  çıkar ve ClientHello parçalanır. QUIC engellendiği için tarayıcı TCP'ye
  düşer.

## Modlar

| Mod | Kapsam | Gereksinim |
|---|---|---|
| `proxy` | Tarayıcı ve proxy destekleyen uygulamalar | Yönetici gerekmez |
| `system` | Tüm sistem (Discord masaüstü dahil) | Yönetici + WinDivert sürücüsü |
| `auto` | Önce sistem modunu dener, olmazsa proxy'ye düşer | — |

## Testler

```powershell
go test ./...
```

Testler gerçek bir TLS sunucusu üzerinde parçalanmış ClientHello'nun hâlâ
kabul edildiğini ve alan adının tek bir record içinde bulunmadığını doğrular;
ayrıca canlı olarak example.com adresine proxy üzerinden HTTPS isteği atar.

## Sınırlar

* SNI parçalama, alan adını **TCP düzeyinde** taşıyan DPI'lara karşı etkilidir.
  Uygulamanın TLS kaydını bütün olarak birleştiren ve SNI'yi yeniden
  oluşturan çok gelişmiş DPI'lar bunu aşabilir.
* UDP üzerinden çalışan protokoller (Discord sesli sohbet dahil) SNI taşımaz;
  bu trafiğe müdahale edilmez.
* WinDivert modu Windows'a özgüdür.

* ## Program nasıl çalışmalı?

### Başlatma akışı

1. Arayüzde güç düğmesine tıklayınca motor (`dpibreak.exe`) arka planda
   başlar. Düğme önce **turuncu** (başlatılıyor), sonra **yeşil** (koruma açık)
   olur.
2. Günlükte `durum: calisiyor` satırı görünür. Etkin mod da yazar,
   örneğin `mod: proxy` veya `mod: system`.
3. Tepsi simgesi (konsol sürümünde) ve arayüz aynı anda kullanılabilir,
   ikisi de aynı motoru yönetir.

### Modlar

| Mod | Ne yapar | Yönetici izni | Ne için uygun |
|---|---|---|---|
| **Proxy** | `127.0.0.1:8890` adresinde yerel proxy açar | Gerekmez | Tarayıcılar |
| **Sistem geneli** | WinDivert ile giden paketleri yakalayıp parçalar | Gerekir | Discord masaüstü dahil tüm uygulamalar |
| **Otomatik** | Önce sistem geneli modu dener, olmazsa Proxy'ye geçer | Önerilir | Varsayılan |

Otomatik modda sistem geneli mod başlamazsa (yönetici izni yok ya da
`WinDivert.dll` bulunamadı) program çökmez. Günlükte `proxy moduna
geciliyor` uyarısı yazar ve Proxy modunda çalışmaya devam eder.

### Çalışırken olması gerekenler

- DNS çözümleyici `127.0.0.1:5354` adresinde dinler. Sorgular DoH ile
  Google ve Cloudflare'a gider.
- **Sistem proxy'si** seçeneği açıksa, Windows'un proxy ayarı otomatik olarak
  yerel proxy'ye yönlendirilir.
- HTTPS bağlantılarının ilk paketi (ClientHello) seçilen sayıda parçaya
  bölünür. Varsayılan 4 parçadır.
- Ayarlar çalışırken kilitlidir. Değiştirmek için önce durdurup yeniden
  başlatın.

### Durdurma

- Güç düğmesine tekrar tıklayınca ya da pencereyi kapatınca motor durur.
- Sistem proxy ayarı **önceki haline geri alınır**.
- Beklenmedik bir kapanma olursa arayüz kırmızı "Hata" durumuna geçer ve
  günlükte nedenini gösterir.

### Doğrulama

1. Arayüzde **Bağlantı testi** bölümünden `discord.com` gibi bir alan adını
   test edin. DNS çözümleme ve HTTPS bağlantısı sonucu görünür.
2. Komut satırından da deneyebilirsiniz:
   \`\`\`
   dpibreak.exe -check discord.com
   \`\`\`
   Bu komut alan adını DoH ile çözüp IP adreslerini yazar.

### Komut satırı (konsol modu)

\`\`\`
dpibreak.exe -console -mode system -frag 4 -proxy 127.0.0.1:8890 -dns 127.0.0.1:5354
\`\`\`

Konsol modunda şu komutlar yazılabilir: `baslat`, `durdur`, `durum`,
`coz <alan>`, `cik`.

### Sık karşılaşılan sorunlar

| Belirti | Neden | Çözüm |
|---|---|---|
| "Port kullanımda" hatası | DNS ya da proxy portunu başka program kullanıyor | Ayarlardan farklı bir port yazın |
| Sistem geneli mod çalışmıyor | Yönetici izni ya da WinDivert dosyaları eksik | Yönetici olarak açın, `WinDivert.dll` ve `WinDivert64.sys` dosyalarını exe'nin yanına koyun |
| Antivirüs uyarısı | Ağ trafiğine müdahale eden araçlar sık işaretlenir | Klasörü istisna listesine ekleyin |
| Site hâlâ açılmıyor | Engel IP tabanlı olabilir | Bu araç yalnızca SNI/DNS engellerini hedefler |
| Program kapandıktan sonra internet bozuk | Sistem proxy ayarı geri alınmamış olabilir | Windows Ayarlar > Ağ > Proxy bölümünden proxy'yi kapatın |
