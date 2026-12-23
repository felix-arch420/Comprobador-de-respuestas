#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
=============================================================================
  PACKETCHECK PRO v10  —  Validador de Red y Paquetes (Offline/Online)
  Propietario / Autor: null_ptr_404 🐉
=============================================================================
  Herramienta de diagnóstico para redes AUTORIZADAS.
  Detecta:
    - DNS (IPv4/IPv6) + DNS 53 UDP/TCP
    - Puertos abiertos TCP (80, 443, 5228-5230, 22, 53, 8080, 8443, ...)
    - TLS/SSL + Certificado completo (Subject, Issuer, Validez, Días, Serial)
    - HTTP 80 / HTTPS 443 real (status, headers, redirecciones, WS 101, EvPro)
    - Conexión Inversa / Proxy WebSocket (/wss + Upgrade + SNI)
    - Google FCM Push TLS (5228-5230 agrupado)
    - SSH banner real
    - CDN / Infraestructura (Cloudflare, AmazonS3, Google, Akamai, etc.)
    - TX/RX reales (bytes enviados/recibidos)
    - Veredicto: TIRA DATOS / NO TIRA DATOS / HOST MUERTO
  Guarda reportes en /resultados/ y permite borrarlos desde el panel.
  Firma: null_ptr_404 🐉 solo en el banner superior.
=============================================================================
"""

import os
import sys
import json
import ssl
import time
import socket
import base64
import datetime
from concurrent.futures import ThreadPoolExecutor

# ---------------------------------------------------------------------------
# Colorama opcional (fallback si no está instalado)
# ---------------------------------------------------------------------------
try:
    from colorama import init as _cinit, Fore, Style
    _cinit(autoreset=True)
    VERDE    = Fore.GREEN
    ROJO     = Fore.RED
    AMARILLO = Fore.YELLOW
    AZUL     = Fore.CYAN
    RESET    = Style.RESET_ALL
    NEGRITA  = Style.BRIGHT
except Exception:
    VERDE = ROJO = AMARILLO = AZUL = RESET = NEGRITA = ""

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------
PROPIETARIO = "null_ptr_404 🐉"

PUERTOS_CLAVE = [
    (80,    "HTTP"),
    (443,   "HTTPS/TLS"),
    (8080,  "HTTP-Alt"),
    (8443,  "HTTPS-Alt"),
    (5228,  "Google FCM Push TLS"),
    (5229,  "Google FCM Push TLS"),
    (5230,  "Google FCM Push TLS"),
    (22,    "SSH"),
    (53,    "DNS/TCP"),
    (853,   "DoT/TLS"),
    (21,    "FTP"),
    (25,    "SMTP"),
    (445,   "SMB"),
    (3389,  "RDP"),
]


# ===========================================================================
#  UTILIDADES
# ===========================================================================
def ahora_humano():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ahora_iso():
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def limpiar_pantalla():
    os.system("clear" if os.name != "nt" else "cls")


def crear_dir_resultados():
    if not os.path.isdir("resultados"):
        os.makedirs("resultados", exist_ok=True)
    return "resultados"


def sanitizar_nombre(texto):
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in texto)[:60]


def guardar_reporte(nombre_base, contenido_texto):
    crear_dir_resultados()
    nombre = f"resultados/{nombre_base}_{ahora_iso()}.txt"
    try:
        with open(nombre, "w", encoding="utf-8") as f:
            f.write(contenido_texto)
        return nombre
    except Exception as e:
        print(f"{ROJO}[!] No se pudo guardar reporte: {e}{RESET}")
        return None


def _crear_socket_ipv4(timeout=5.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    return s


def _contexto_tls():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    except Exception:
        pass
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except Exception:
        pass
    return ctx


# ===========================================================================
#  DNS / TCP / TLS / HTTP / WS / SSH
# ===========================================================================
def resolver_dns(host):
    res = {"ipv4": [], "ipv6": [], "error": None}
    try:
        for fam, _, _, _, sockaddr in socket.getaddrinfo(host, None):
            ip = sockaddr[0]
            if fam == socket.AF_INET and ip not in res["ipv4"]:
                res["ipv4"].append(ip)
            elif fam == socket.AF_INET6 and ip not in res["ipv6"]:
                res["ipv6"].append(ip)
        if not res["ipv4"] and not res["ipv6"]:
            res["error"] = "Host no resuelto por DNS"
    except Exception as e:
        res["error"] = f"DNS error: {e}"
    return res


def check_dns_53(ip, host):
    query = (
        b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        + b"".join(bytes([len(p)]) + p.encode() for p in host.split("."))
        + b"\x00\x00\x01\x00\x01"
    )
    out = {"udp": False, "tcp": False, "rx_udp": 0, "rx_tcp": 0, "tx_udp": len(query), "tx_tcp": 0}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        s.sendto(query, (ip, 53))
        try:
            data, _ = s.recvfrom(512)
            out["udp"] = len(data) > 0
            out["rx_udp"] = len(data)
        except socket.timeout:
            pass
        s.close()
    except Exception:
        pass
    try:
        s = _crear_socket_ipv4(2.5)
        s.connect((ip, 53))
        pkt = len(query).to_bytes(2, "big") + query
        s.sendall(pkt)
        out["tx_tcp"] = len(pkt)
        s.settimeout(2.0)
        try:
            data = s.recv(512)
            out["tcp"] = len(data) > 0
            out["rx_tcp"] = len(data)
        except socket.timeout:
            pass
        s.close()
    except Exception:
        pass
    return out


def tcp_connect(ip, puerto, timeout=4.0):
    t0 = time.time()
    try:
        s = _crear_socket_ipv4(timeout)
        s.connect((ip, puerto))
        s.close()
        return True, int((time.time() - t0) * 1000)
    except Exception:
        return False, None


def tls_conectar(host, ip, puerto=443, timeout=7.0, enviar_byte=False):
    info = {
        "ok": False, "version": None, "cipher": None,
        "cert": {}, "dias_restantes": None, "error": None,
        "ip": ip, "puerto": puerto, "tx": 0, "rx": 0,
    }
    try:
        raw = _crear_socket_ipv4(timeout)
        raw.connect((ip, puerto))
        ctx = _contexto_tls()
        ss = ctx.wrap_socket(raw, server_hostname=host)
        info["ok"] = True
        info["version"] = ss.version()
        try:
            c = ss.cipher()
            info["cipher"] = c[0] if c else None
        except Exception:
            pass

        cert = ss.getpeercert()
        if cert:
            def dn(t):
                if not t:
                    return "-"
                return ", ".join(f"{k}={v}" for r in t for k, v in r)
            info["cert"] = {
                "subject": dn(cert.get("subject")),
                "issuer": dn(cert.get("issuer")),
                "notBefore": cert.get("notBefore"),
                "notAfter": cert.get("notAfter"),
                "serial": cert.get("serialNumber"),
            }
            try:
                fin = ssl.cert_time_to_seconds(cert.get("notAfter"))
                info["dias_restantes"] = int((fin - time.time()) // 86400)
            except Exception:
                pass

        if enviar_byte:
            try:
                payload = b"\x00\x00"
                ss.sendall(payload)
                info["tx"] = len(payload)
                ss.settimeout(1.5)
                try:
                    resp = ss.recv(64)
                    info["rx"] = len(resp) if resp else 0
                except Exception:
                    pass
            except Exception:
                pass

        ss.close()
    except Exception as e:
        info["error"] = f"{type(e).__name__}: {e}"
    return info


def http_real(host, ip, puerto, use_tls=False, timeout=7.0):
    out = {
        "ok": False, "status": None, "status_line": None, "headers": {},
        "tx": 0, "rx": 0, "tiempo_ms": None, "redireccion": None,
        "websocket": False, "evpro": False, "error": None, "ip": ip,
        "raw_preview": "",
    }
    req = (
        f"GET / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: Mozilla/5.0 (Linux; Android 13) PacketCheckPro/10.0\r\n"
        f"Accept: */*\r\n"
        f"Accept-Encoding: identity\r\n"
        f"Connection: close\r\n\r\n"
    ).encode()
    t0 = time.time()
    sock = None
    try:
        raw = _crear_socket_ipv4(timeout)
        raw.connect((ip, puerto))
        if use_tls:
            ctx = _contexto_tls()
            sock = ctx.wrap_socket(raw, server_hostname=host)
        else:
            sock = raw

        sock.sendall(req)
        out["tx"] = len(req)

        chunks = []
        sock.settimeout(2.5)
        while True:
            try:
                d = sock.recv(4096)
                if not d:
                    break
                chunks.append(d)
                if sum(len(c) for c in chunks) > 131072:
                    break
            except socket.timeout:
                break
        data = b"".join(chunks)
        out["rx"] = len(data)
        out["tiempo_ms"] = int((time.time() - t0) * 1000)

        if data:
            out["ok"] = True
            texto = data.decode(errors="ignore")
            out["raw_preview"] = texto[:300]
            primera = texto.split("\r\n", 1)[0]
            out["status_line"] = primera
            partes = primera.split(" ")
            if len(partes) >= 2 and partes[1].isdigit():
                out["status"] = int(partes[1])
            for linea in texto.split("\r\n")[1:]:
                if ":" in linea:
                    k, v = linea.split(":", 1)
                    out["headers"][k.strip()] = v.strip()
            if out["status"] == 101:
                out["websocket"] = True
            ct = out["headers"].get("Content-Type", "").lower()
            if "event-stream" in ct or "evpro" in ct:
                out["evpro"] = True
            if out["status"] in (301, 302, 307, 308):
                out["redireccion"] = out["headers"].get("Location")
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    finally:
        try:
            if sock:
                sock.close()
        except Exception:
            pass
    return out


def probar_conexion_inversa(host, ip, puerto=443, sni_custom=None, ruta="/wss", use_tls=True, timeout=6.0):
    sni = sni_custom or host
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET {ruta} HTTP/1.1\r\n"
        f"Host: {sni}\r\n"
        f"User-Agent: Mozilla/5.0 PacketCheckPro/10.0\r\n"
        f"Connection: Upgrade\r\n"
        f"Upgrade: websocket\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode()
    out = {
        "ok": False, "status": None, "status_line": None, "headers": {},
        "tx": len(req), "rx": 0, "sni": sni, "ip": ip, "puerto": puerto,
        "tls": None, "error": None,
    }
    sock = None
    try:
        raw = _crear_socket_ipv4(timeout)
        raw.connect((ip, puerto))
        if use_tls:
            ctx = _contexto_tls()
            sock = ctx.wrap_socket(raw, server_hostname=sni)
            out["tls"] = sock.version()
        else:
            sock = raw
        sock.sendall(req)
        chunks = []
        sock.settimeout(2.5)
        while True:
            try:
                d = sock.recv(4096)
                if not d:
                    break
                chunks.append(d)
                if sum(len(c) for c in chunks) > 32768:
                    break
            except socket.timeout:
                break
        data = b"".join(chunks)
        out["rx"] = len(data)
        if data:
            out["ok"] = True
            texto = data.decode(errors="ignore")
            primera = texto.split("\r\n", 1)[0]
            out["status_line"] = primera
            partes = primera.split(" ")
            if len(partes) >= 2 and partes[1].isdigit():
                out["status"] = int(partes[1])
            for linea in texto.split("\r\n")[1:]:
                if ":" in linea:
                    k, v = linea.split(":", 1)
                    out["headers"][k.strip()] = v.strip()
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    finally:
        try:
            if sock:
                sock.close()
        except Exception:
            pass
    return out


def probar_ssh(ip, timeout=4.0):
    out = {"ok": False, "banner": None, "tx": 0, "rx": 0}
    try:
        s = _crear_socket_ipv4(timeout)
        s.connect((ip, 22))
        banner_cli = b"SSH-2.0-PacketCheckPro\r\n"
        s.sendall(banner_cli)
        out["tx"] = len(banner_cli)
        s.settimeout(2.0)
        try:
            data = s.recv(256)
            if data:
                out["rx"] = len(data)
                out["banner"] = data.decode(errors="ignore").strip().split("\r\n")[0][:60]
                out["ok"] = True
        except socket.timeout:
            pass
        s.close()
    except Exception:
        pass
    return out


# ===========================================================================
#  CDN / INFRAESTRUCTURA
# ===========================================================================
def detectar_cdn(host, headers, issuer, ip):
    h = (host or "").lower()
    texto = " ".join([h, str(headers or {}), str(issuer or ""), str(ip or "")]).lower()

    # Servicios propios de Google (antes de Google Cloud)
    if any(x in h for x in [
        "mtalk.google", "fcm", "gcm", "googleapis", "google.com",
        "googleusercontent", "gstatic", "gvt1", "gvt2", "1e100.net",
        "android.clients.google", "play.googleapis", "firebaseio",
    ]):
        if "mtalk" in h or "fcm" in h or "gcm" in h:
            return "Servicio de Google (FCM/Push)"
        return "Servicio de Google"

    reglas = [
        ("Cloudflare", ["cloudflare", "cf-ray", "cf-cache", "cfuvid"]),
        ("Amazon CloudFront", ["cloudfront", "x-amz-cf"]),
        ("Amazon S3", ["amazons3", "x-amz-request-id", "s3.amazonaws"]),
        ("AWS", ["amazonaws", "x-amz-"]),
        ("Akamai / AkamaiGHost", ["akamai", "akamaiedge", "edgesuite", "akamaighost", "edgekey"]),
        ("Fastly", ["fastly", "x-fastly", "varnish"]),
        ("Azure", ["azure", "msecnd", "azureedge"]),
        ("Oracle Cloud", ["oracle", "akamai-oci", "opc-"]),
        ("Apple / iCloud", ["apple", "icloud", "akadns"]),
        ("Meta / Facebook", ["facebook", "fbcdn", "meta"]),
        ("DigitalOcean", ["digitalocean", "do.co"]),
        ("Alibaba / AliCDN", ["alicdn", "alibaba", "aliyun"]),
        ("Imperva", ["imperva", "incapsula", "x-iinfo"]),
        ("Sucuri", ["sucuri", "x-sucuri"]),
        ("BunnyCDN", ["bunnycdn", "b-cdn"]),
        ("Heroku", ["heroku", "herokudns"]),
        ("Vercel", ["vercel"]),
        ("Netlify", ["netlify"]),
        ("GitHub Pages", ["github.io"]),
    ]
    for n, ks in reglas:
        if any(k in texto for k in ks):
            return n
    return "Directo / Desconocido"


# ===========================================================================
#  PACKET CHECK COMPLETO
# ===========================================================================
def packet_check(host):
    res = {
        "host": host,
        "fecha": ahora_humano(),
        "propietario": PROPIETARIO,
        "dns": {},
        "dns53": {"udp": False, "tcp": False, "rx_udp": 0, "rx_tcp": 0},
        "puertos_abiertos": [],
        "protocolos": [],
        "tls443": None,
        "tls_push": None,
        "http80": None,
        "https443": None,
        "ssh": None,
        "websocket": None,
        "evpro": False,
        "conexion_inversa": None,
        "cdn": "Desconocido",
        "tira_datos": False,
        "host_muerto": False,
        "explicacion": "",
        "ip_principal": None,
    }

    res["dns"] = resolver_dns(host)
    if not res["dns"]["ipv4"] and not res["dns"]["ipv6"]:
        res["explicacion"] = res["dns"].get("error") or "DNS no resolvió."
        res["host_muerto"] = True
        return res

    ips = list(res["dns"]["ipv4"][:2])
    if not ips and res["dns"]["ipv6"]:
        ips = list(res["dns"]["ipv6"][:1])
    if not ips:
        res["explicacion"] = "Sin IPs utilizables."
        res["host_muerto"] = True
        return res
    res["ip_principal"] = ips[0]

    if res["dns"]["ipv4"]:
        res["dns53"] = check_dns_53(res["dns"]["ipv4"][0], host)

    # TCP connect paralelo
    tcp_hits = {}
    with ThreadPoolExecutor(max_workers=30) as ex:
        futs = {}
        for ip in ips:
            for p, _ in PUERTOS_CLAVE:
                futs[ex.submit(tcp_connect, ip, p)] = (ip, p)
        for f in futs:
            ip, p = futs[f]
            try:
                ok, ms = f.result()
                if ok:
                    tcp_hits[(ip, p)] = ms
            except Exception:
                pass

    nombre_puerto = dict(PUERTOS_CLAVE)
    por_puerto = {}
    for (ip, p), ms in sorted(tcp_hits.items(), key=lambda x: (x[0][1], x[1])):
        if p not in por_puerto:
            por_puerto[p] = {
                "puerto": p, "ip": ip, "ms": ms,
                "servicio": nombre_puerto.get(p, f"TCP/{p}"),
            }
    res["puertos_abiertos"] = list(por_puerto.values())

    # TLS 443
    if 443 in por_puerto:
        ips_443 = [ip for (ip, p) in tcp_hits if p == 443]
        for ip in ips_443:
            t = tls_conectar(host, ip, 443, enviar_byte=True)
            if t.get("ok"):
                res["tls443"] = t
                break
        if not res["tls443"]:
            res["tls443"] = {"ok": False, "error": "TLS falló en todas las IPs"}

    # HTTP 80 / HTTPS 443
    if 80 in por_puerto:
        res["http80"] = http_real(host, por_puerto[80]["ip"], 80, use_tls=False)

    if 443 in por_puerto:
        ip443 = (res["tls443"].get("ip") if res["tls443"] and res["tls443"].get("ok")
                 else por_puerto[443]["ip"])
        res["https443"] = http_real(host, ip443, 443, use_tls=True)

    # Google FCM Push
    for p in (5228, 5229, 5230):
        if p in por_puerto:
            t = tls_conectar(host, por_puerto[p]["ip"], p, timeout=6.0, enviar_byte=True)
            t["puerto"] = p
            res["tls_push"] = t
            break

    if 22 in por_puerto:
        res["ssh"] = probar_ssh(por_puerto[22]["ip"])

    # WebSocket normal
    if res["http80"] and res["http80"].get("websocket"):
        res["websocket"] = {"puerto": 80, "status": 101}
    elif res["https443"] and res["https443"].get("websocket"):
        res["websocket"] = {"puerto": 443, "status": 101}
    else:
        if 80 in por_puerto:
            ws = probar_conexion_inversa(host, por_puerto[80]["ip"], 80, use_tls=False)
            if ws.get("status") == 101:
                res["websocket"] = {"puerto": 80, "status": 101}
        if not res["websocket"] and 443 in por_puerto:
            ip443 = (res["tls443"].get("ip") if res["tls443"] and res["tls443"].get("ok")
                     else por_puerto[443]["ip"])
            ws = probar_conexion_inversa(host, ip443, 443, use_tls=True)
            if ws.get("status") == 101:
                res["websocket"] = {"puerto": 443, "status": 101}

    if (res["http80"] and res["http80"].get("evpro")) or (res["https443"] and res["https443"].get("evpro")):
        res["evpro"] = True

    # Conexión Inversa /wss
    if 443 in por_puerto:
        ip443 = (res["tls443"].get("ip") if res["tls443"] and res["tls443"].get("ok")
                 else por_puerto[443]["ip"])
        res["conexion_inversa"] = probar_conexion_inversa(host, ip443, 443, sni_custom=host, ruta="/wss", use_tls=True)

    # Resumen protocolos
    proto = []

    if res["http80"] and res["http80"].get("ok"):
        h = res["http80"]
        proto.append({
            "protocolo": f"HTTP (TCP/80) [{h.get('status') or '-'}]",
            "tx": h["tx"], "rx": h["rx"],
            "detalle": h.get("status_line") or "",
        })
    elif 80 in por_puerto:
        proto.append({
            "protocolo": "TCP/80 abierto",
            "tx": 0, "rx": 0,
            "detalle": f"Puerto abierto en {por_puerto[80]['ms']} ms",
        })

    if res["https443"] and res["https443"].get("ok"):
        h = res["https443"]
        proto.append({
            "protocolo": f"HTTPS (TLS/TCP/443) [{h.get('status') or '-'}]",
            "tx": h["tx"], "rx": h["rx"],
            "detalle": h.get("status_line") or "",
        })
    elif 443 in por_puerto:
        t = res["tls443"] or {}
        if t.get("ok"):
            proto.append({
                "protocolo": "TLS (TCP/443) — Handshake OK",
                "tx": t.get("tx", 0), "rx": t.get("rx", 0),
                "detalle": f"{t.get('version')} | {t.get('cipher')}",
            })
        else:
            proto.append({
                "protocolo": "TCP/443 abierto (TLS interceptado/timeout)",
                "tx": 0, "rx": 0,
                "detalle": f"Puerto abierto en {por_puerto[443]['ms']} ms",
            })

    if res["tls_push"]:
        t = res["tls_push"]
        if t.get("ok"):
            proto.append({
                "protocolo": f"Google FCM Push TLS (TCP/{t['puerto']}) [grupo 5228-5230]",
                "tx": t.get("tx", 0), "rx": t.get("rx", 0),
                "detalle": f"{t.get('version')} | {t.get('cipher')} (jala TLS)",
            })
        else:
            proto.append({
                "protocolo": f"Google FCM Push TLS (TCP/{t['puerto']}) [grupo 5228-5230]",
                "tx": 0, "rx": 0,
                "detalle": f"Puerto abierto | TLS: {str(t.get('error'))[:45]}",
            })

    if res["ssh"] and res["ssh"].get("ok"):
        s = res["ssh"]
        proto.append({
            "protocolo": "SSH (TCP/22)",
            "tx": s["tx"], "rx": s["rx"],
            "detalle": s.get("banner") or "SSH banner",
        })

    if res["websocket"]:
        proto.append({
            "protocolo": f"WebSocket (TCP/{res['websocket']['puerto']})",
            "tx": 0, "rx": 0,
            "detalle": "HTTP 101 Switching Protocols",
        })

    if res["evpro"]:
        proto.append({
            "protocolo": "Event-Stream / EvPro",
            "tx": 0, "rx": 0,
            "detalle": "Content-Type: text/event-stream",
        })

    if res["conexion_inversa"] and res["conexion_inversa"].get("ok"):
        inv = res["conexion_inversa"]
        jala = inv.get("status") in (101, 200, 404, 400)
        proto.append({
            "protocolo": f"Conexión Inversa /wss (TCP/443) [{inv.get('status') or '-'}]",
            "tx": inv["tx"], "rx": inv["rx"],
            "detalle": f"SNI={inv['sni']} | {inv.get('status_line') or ''} | {'JALA' if jala else 'NO JALA'}",
        })

    if res["dns53"].get("udp") or res["dns53"].get("tcp"):
        proto.append({
            "protocolo": "DNS (UDP/TCP 53)",
            "tx": res["dns53"].get("tx_udp", 0) + res["dns53"].get("tx_tcp", 0),
            "rx": res["dns53"].get("rx_udp", 0) + res["dns53"].get("rx_tcp", 0),
            "detalle": f"UDP:{res['dns53'].get('udp')} ({res['dns53'].get('rx_udp', 0)}B) | TCP:{res['dns53'].get('tcp')} ({res['dns53'].get('rx_tcp', 0)}B)",
        })

    ya = {80, 443, 5228, 5229, 5230, 22, 53}
    for p, info in por_puerto.items():
        if p in ya:
            continue
        proto.append({
            "protocolo": f"{info['servicio']} (TCP/{p})",
            "tx": 0, "rx": 0,
            "detalle": f"Puerto abierto en {info['ms']} ms ({info['ip']})",
        })

    res["protocolos"] = proto

    # CDN / Infra
    hdrs = {}
    if res["https443"] and res["https443"].get("headers"):
        hdrs.update(res["https443"]["headers"])
    if res["http80"] and res["http80"].get("headers"):
        hdrs.update(res["http80"]["headers"])
    issuer = ((res["tls443"] or {}).get("cert") or {}).get("issuer")
    res["cdn"] = detectar_cdn(host, hdrs, issuer, res["ip_principal"])

    # Veredicto / Host muerto
    if res["puertos_abiertos"]:
        res["tira_datos"] = True
        res["host_muerto"] = False
        res["explicacion"] = (
            f"{len(res['puertos_abiertos'])} puerto(s) TCP abierto(s): "
            + ", ".join(str(p["puerto"]) for p in res["puertos_abiertos"])
            + ". El host responde y tira paquetes."
        )
    else:
        res["tira_datos"] = False
        res["host_muerto"] = True
        res["explicacion"] = "Ningún puerto TCP respondió. Host muerto o bloqueado."

    return res


# ===========================================================================
#  INTERFAZ
# ===========================================================================
def cabecera():
    print(f"\n{AZUL}╔══════════════════════════════════════════════════════╗{RESET}")
    print(f"{AZUL}║{RESET}  {NEGRITA}{VERDE}PACKETCHECK PRO{RESET} v10  {AMARILLO}—  null_ptr_404 🐉{RESET}        {AZUL}║{RESET}")
    print(f"{AZUL}╚══════════════════════════════════════════════════════╝{RESET}")


def mostrar_resultado(r):
    print(f"\n{AZUL}──────────────────────────────────────────────────────{RESET}")
    print(f" {NEGRITA}HOST:{RESET} {r['host']}")
    print(f" {NEGRITA}Fecha:{RESET} {r['fecha']}")
    print(f"{AZUL}──────────────────────────────────────────────────────{RESET}")

    print(f" {AMARILLO}[IP Address]{RESET}")
    v4 = r["dns"].get("ipv4", [])
    v6 = r["dns"].get("ipv6", [])
    print(f"   IPv4 : {', '.join(v4) if v4 else '-'}")
    print(f"   IPv6 : {', '.join(v6) if v6 else '-'}")
    d = r.get("dns53", {})
    print(f"   DNS 53/UDP: {'OK' if d.get('udp') else 'NO'} ({d.get('rx_udp', 0)} B)   DNS 53/TCP: {'OK' if d.get('tcp') else 'NO'} ({d.get('rx_tcp', 0)} B)")

    print(f"\n {AMARILLO}[Puertos Abiertos 🔓]{RESET}")
    if r["puertos_abiertos"]:
        for p in r["puertos_abiertos"]:
            print(f"   {VERDE}🔓 TCP/{p['puerto']:<5}{RESET}  {p['servicio']:<28} {p['ms']} ms  ({p['ip']})")
    else:
        print(f"   {ROJO}○ Ningún puerto TCP abierto.{RESET}")

    print(f"\n {AMARILLO}[Protocolos que Tiran Paquetes / Datos]{RESET}")
    if r["protocolos"]:
        for pr in r["protocolos"]:
            print(f"   {VERDE}●{RESET} {pr['protocolo']}   {NEGRITA}TX:{pr['tx']}B / RX:{pr['rx']}B{RESET}")
            if pr.get("detalle"):
                print(f"       ↳ {str(pr['detalle'])[:62]}")
    else:
        print(f"   {ROJO}○ Ningún protocolo respondió con datos.{RESET}")

    tls = r.get("tls443") or {}
    print(f"\n {AMARILLO}[Certificado SSL / TLS 443]{RESET}")
    if tls.get("ok"):
        print(f"   {VERDE}✓ {tls.get('version')} | {tls.get('cipher')}{RESET}")
        c = tls.get("cert") or {}
        if c:
            print(f"   Subject : {str(c.get('subject'))[:52]}")
            print(f"   Issuer  : {str(c.get('issuer'))[:52]}")
            print(f"   Válido  : {str(c.get('notBefore'))[:16]} → {str(c.get('notAfter'))[:16]}")
            dias = tls.get("dias_restantes")
            if dias is not None:
                col = VERDE if dias > 30 else (AMARILLO if dias > 0 else ROJO)
                print(f"   Días restantes: {col}{dias}{RESET}")
    else:
        print(f"   {ROJO}No disponible ({tls.get('error') or 'sin TLS'}){RESET}")

    for etq, h in (("HTTP 80", r.get("http80")), ("HTTPS 443", r.get("https443"))):
        if h and h.get("ok"):
            print(f"\n {AMARILLO}[{etq}]{RESET} {NEGRITA}{h.get('status_line')}{RESET} ({h.get('tiempo_ms')}ms, TX:{h['tx']}B RX:{h['rx']}B)")
            for k, v in list(h.get("headers", {}).items())[:8]:
                print(f"   {k}: {str(v)[:52]}")
            if h.get("redireccion"):
                print(f"   {AMARILLO}↪ Redirige a: {h['redireccion'][:52]}{RESET}")
            if h.get("websocket"):
                print(f"   {VERDE}↪ WebSocket 101 Switching Protocols{RESET}")
            if h.get("evpro"):
                print(f"   {VERDE}↪ Event-Stream / EvPro detectado{RESET}")
        elif h and h.get("error"):
            print(f"\n {AMARILLO}[{etq}]{RESET}: {ROJO}{h['error']}{RESET}")

    inv = r.get("conexion_inversa")
    if inv:
        print(f"\n {AMARILLO}[Conexión Inversa / Proxy WebSocket /wss]{RESET}")
        if inv.get("ok"):
            st = inv.get("status")
            jala = st in (101, 200, 404, 400)
            col = VERDE if jala else ROJO
            print(f"   {col}{'✓ JALA COMO CONEXIÓN INVERSA' if jala else '✗ NO JALA'}{RESET}  [{st}]")
            print(f"   SNI: {inv.get('sni')} -> {inv.get('ip')}:{inv.get('puerto')}  TLS: {inv.get('tls')}")
            print(f"   TX:{inv['tx']}B / RX:{inv['rx']}B   {inv.get('status_line') or ''}")
        else:
            print(f"   {ROJO}No respondió: {inv.get('error')}{RESET}")

    print(f"\n {AMARILLO}[Infraestructura / CDN]{RESET}  {VERDE}{r['cdn']}{RESET}")

    print(f"\n {AMARILLO}[Diagnóstico]{RESET}")
    print(f"   {r['explicacion']}")

    print(f"\n{AZUL}──────────────────────────────────────────────────────{RESET}")
    if r.get("host_muerto"):
        print(f"  {ROJO}{NEGRITA}☠️ HOST MUERTO / SIN RESPUESTA{RESET}")
        print(f"  {ROJO}{NEGRITA}❌ VEREDICTO FINAL: NO TIRA DATOS (NO){RESET}")
    elif r["tira_datos"]:
        print(f"  {VERDE}{NEGRITA}✅ VEREDICTO FINAL: TIRA DATOS / PAQUETES (SÍ){RESET}")
    else:
        print(f"  {ROJO}{NEGRITA}❌ VEREDICTO FINAL: NO TIRA DATOS (NO){RESET}")
    print(f"{AZUL}──────────────────────────────────────────────────────{RESET}\n")


def opcion_escanear():
    limpiar_pantalla()
    cabecera()
    host = input(f"\n{VERDE}Host / URL (ej: google.com): {RESET}").strip()
    if not host:
        return
    if host.startswith(("http://", "https://")):
        host = host.split("://", 1)[1].split("/", 1)[0]
    print(f"\n{AZUL}[*] Escaneando {host} en todos los protocolos...{RESET}")
    try:
        res = packet_check(host)
        mostrar_resultado(res)

        nombre = sanitizar_nombre(host)
        lineas = [
            "PacketCheck Pro v10 - Reporte",
            f"Host: {host}",
            f"Fecha: {res['fecha']}",
            "=" * 60,
            f"IPv4: {res['dns'].get('ipv4')}",
            f"IPv6: {res['dns'].get('ipv6')}",
            f"DNS 53/UDP: {res['dns53'].get('udp')} (rx {res['dns53'].get('rx_udp')}B) | TCP: {res['dns53'].get('tcp')} (rx {res['dns53'].get('rx_tcp')}B)",
            "",
            "PUERTOS ABIERTOS:",
        ]
        for p in res["puertos_abiertos"]:
            lineas.append(f"  TCP/{p['puerto']} {p['servicio']} {p['ms']} ms ({p['ip']})")
        lineas.append("")
        lineas.append("PROTOCOLOS ACTIVOS:")
        for pr in res["protocolos"]:
            lineas.append(f"  {pr['protocolo']} | TX={pr['tx']}B RX={pr['rx']}B | {pr['detalle']}")
        lineas.append("")
        lineas.append("TLS 443:")
        lineas.append(json.dumps(res.get("tls443"), indent=2, ensure_ascii=False, default=str))
        lineas.append("TLS PUSH:")
        lineas.append(json.dumps(res.get("tls_push"), indent=2, ensure_ascii=False, default=str))
        lineas.append("HTTP 80:")
        lineas.append(json.dumps(res.get("http80"), indent=2, ensure_ascii=False, default=str))
        lineas.append("HTTPS 443:")
        lineas.append(json.dumps(res.get("https443"), indent=2, ensure_ascii=False, default=str))
        lineas.append("CONEXIÓN INVERSA /wss:")
        lineas.append(json.dumps(res.get("conexion_inversa"), indent=2, ensure_ascii=False, default=str))
        lineas.append("")
        lineas.append(f"CDN: {res['cdn']}")
        lineas.append(f"Diagnóstico: {res['explicacion']}")
        if res.get("host_muerto"):
            lineas.append("ESTADO: HOST MUERTO / SIN RESPUESTA")
        lineas.append(f"VEREDICTO: {'TIRA DATOS (SÍ)' if res['tira_datos'] else 'NO TIRA DATOS (NO)'}")

        ruta = guardar_reporte(f"validador_{nombre}", "\n".join(lineas))
        if ruta:
            print(f"{VERDE}[+] Guardado en: {ruta}{RESET}")
    except KeyboardInterrupt:
        print(f"\n{AMARILLO}[!] Cancelado.{RESET}")
    except Exception as e:
        print(f"{ROJO}[!] Error: {type(e).__name__}: {e}{RESET}")


def opcion_borrar():
    if not os.path.isdir("resultados"):
        print(f"{AMARILLO}No hay carpeta resultados/.{RESET}")
        return
    archivos = os.listdir("resultados")
    if not archivos:
        print(f"{AMARILLO}No hay archivos para borrar.{RESET}")
        return
    print(f"{ROJO}Se borrarán {len(archivos)} archivos de resultados/.{RESET}")
    conf = input(f"{VERDE}¿Confirmás? (s/n): {RESET}").strip().lower()
    if conf == "s":
        for a in archivos:
            try:
                os.remove(os.path.join("resultados", a))
            except Exception:
                pass
        print(f"{VERDE}[+] Todos los resultados fueron borrados.{RESET}")
    else:
        print(f"{AMARILLO}Cancelado.{RESET}")


def main():
    crear_dir_resultados()
    while True:
        limpiar_pantalla()
        cabecera()
        print(f"\n  {VERDE}[1]{RESET} Escanear Host (ej: google.com)")
        print(f"  {VERDE}[2]{RESET} Borrar todos los resultados")
        print(f"  {VERDE}[3]{RESET} Salir\n")
        op = input(f"{VERDE}Opción: {RESET}").strip()

        if op == "1":
            opcion_escanear()
        elif op == "2":
            opcion_borrar()
        elif op == "3":
            print(f"\n{VERDE}¡Hasta luego! 🐉{RESET}\n")
            sys.exit(0)
        else:
            print(f"{ROJO}Opción inválida.{RESET}")

        input(f"\n{AZUL}Presioná Enter para continuar...{RESET}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{AMARILLO}Saliendo...{RESET}")
        sys.exit(0)
