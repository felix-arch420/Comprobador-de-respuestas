# 🔍 PacketCheck Pro 🐉

**Validador de Red y Paquetes para Termux / Android**

Herramienta de diagnóstico para redes **autorizadas**. Detecta puertos abiertos, TLS/SSL, certificados, headers HTTP/HTTPS, WebSocket 101, EvPro, Conexión Inversa (`/wss`), Google FCM Push (5228-5230), CDN y veredicto real de tráfico.

## ✨ Características

- DNS IPv4/IPv6 + prueba DNS 53 UDP/TCP
- Escaneo TCP multi-puerto en paralelo (80, 443, 8080, 8443, 5228-5230, 22, 53, 853, ...)
- TLS/SSL + Certificado completo (Subject, Issuer, Validez, Días, Serial)
- HTTP 80 / HTTPS 443 real (status line, headers, redirecciones, WebSocket 101, EvPro)
- **Conexión Inversa / Proxy WebSocket `/wss`** con SNI personalizado
- **Google Play Services / FCM Push** (5228-5230 agrupado)
- SSH con banner real
- Detección de CDN: Cloudflare, Amazon S3, CloudFront, Akamai/AkamaiGHost, Fastly, Google, Azure, etc.
- TX/RX reales (bytes enviados/recibidos)
- Veredicto: `✅ TIRA DATOS` / `❌ NO TIRA DATOS` / `☠️ HOST MUERTO`
- Guarda reportes TXT en `/resultados/` y permite borrarlos desde el panel
- **Un solo archivo `.py`** — sin dependencias pesadas

## 🚀 Instalación rápida (Termux)

```bash
pkg install git -y
git clone https://github.com/felix-arch420/Comprobador-de-respuestas.git
cd Comprobador-de-respuestas
bash install.sh
python packetcheck.py
