# dpibreak

Windows için yerel bir DPI (Derin Paket İnceleme) aşma aracı. Ağ servis
sağlayıcılarının SNI'ye bakarak uyguladığı erişim engellerini, bağlantının
içeriğini okumadan ve üçüncü taraf bir sunucuya yönlendirmeden aşmaya çalışır.

## Nasıl çalışır?

- **TLS parçalama:** HTTPS bağlantısının ilk paketini (ClientHello) birden fazla
  parçaya böler, böylece alan adını (SNI) arayan filtreler paketi tanıyamaz.
- **DoH ile DNS:** DNS sorguları yerel bir çözümleyici üzerinden Google ve
  Cloudflare'ın şifreli DNS (DNS over HTTPS) hizmetine gider.
- **Trafik şifresi çözülmez:** Araç HTTPS'i açıp içeriğe bakmaz, sertifika
  değiştirmez. Sadece bağlantıyı iletir.

## Özellikler

- Üç çalışma modu: **Otomatik**, **Proxy** ve **Sistem geneli**
- Proxy modu: yerel proxy (`127.0.0.1:8890`), tarayıcı için uygundur
- Sistem geneli mod: WinDivert ile paketleri yakalar, Discord masaüstü gibi
  proxy kullanmayan uygulamalarda da çalışır (yönetici izni gerekir)
- Ayarlanabilir parça sayısı (2–8)
- İsteğe bağlı Windows sistem proxy ayarı (kapanırken geri alınır)
- Tepsi simgeli konsol uygulaması ve Python (tkinter) ile yazılmış masaüstü arayüzü
- Bağlantı testi ve canlı etkinlik günlüğü

## Gereksinimler

- Windows 10/11 (x64)
- Sistem geneli mod için: [WinDivert](https://reqrypt.org/windivert.html)
  (`WinDivert.dll` ve `WinDivert64.sys`, `dpibreak.exe` ile aynı klasörde)
- Arayüzü kaynak koddan çalıştırmak için: Python 3

## Kurulum ve kullanım

1. Sürümler (Releases) sayfasından dosyaları indirin.
2. `WinDivert.dll` ve `WinDivert64.sys` dosyalarını `dpibreak.exe` ile aynı klasöre koyun.
3. `dpibreak-arayuz.exe` dosyasını (veya `dpibreak_gui.pyw`) yönetici olarak açın.
4. Büyük güç düğmesine tıklayın.

## Derleme

\`\`\`
go build -ldflags="-s -w" -o dpibreak.exe ./cmd/dpibreak
\`\`\`

## Notlar

- Antivirüs programları, ağ trafiğine ve sistem proxy ayarına müdahale ettiği
  için programı yanlış pozitif olarak işaretleyebilir. Kaynak kod açıktır,
  isterseniz kendiniz derleyebilirsiniz.
- Bu araç yalnızca SNI/DNS tabanlı engelleri hedefler. IP engellerini aşmaz.
- Kullanımdan doğan sorumluluk kullanıcıya aittir. Bulunduğunuz ülkenin yasalarını
  göz önünde bulundurun.
