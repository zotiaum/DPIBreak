# dpibreak — yerel DPI asma aracı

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
