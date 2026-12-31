# DUEL

## Çalıştırma (Node 18+)
    npm install
    ADMIN_PASSWORD='yeni-guclu-sifre' npm start          # Linux / macOS
    $env:ADMIN_PASSWORD='yeni-guclu-sifre'; npm start    # Windows PowerShell
Aç: http://localhost:3000

## Yayına alma
- Node çalıştıran bir sunucu gerekir. Yalnızca statik barındırma (GitHub Pages vb.) yetmez.
- Mikrofon yalnızca HTTPS (veya localhost) üzerinde açılır. Önüne HTTPS veren bir ters vekil koy; /ws için WebSocket yükseltmesini aç.
- Ters vekil arkasında TRUST_PROXY=1 ver (giriş deneme sınırı gerçek IP'ye göre çalışsın).
- Bazı ağlarda (katı NAT, mobil) ses için TURN gerekir:
  ICE_SERVERS='[{"urls":"stun:stun.l.google.com:19302"},{"urls":"turn:ALAN_ADI:3478","username":"KULLANICI","credential":"SIFRE"}]'
- Ayarlar: PORT, DATA_FILE. Hesaplar ve son 200 mesaj data.json içinde; kalıcı diskte tut ve yedekle.
- Oturumlar bellekte: sunucu yeniden başlarsa herkes tekrar giriş yapar.

## Kapsam
Sunucuda: hesap, sohbet, profil, sesli kanallar.
Tarayıcıda (eskisi gibi): bakiye, düello, talepler, admin paneli.
