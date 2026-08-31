# autovulnscan

**Escaneo automático de vulnerabilidades en servidores Linux.**

> ⚠️ **Aviso legal** — Herramienta destinada exclusivamente a pentestings y auditorías de seguridad **autorizadas**. El autor no se hace responsable del uso indebido.

---

## Qué hace

Automatiza el flujo de reconocimiento y explotación sobre un servidor remoto, en **4 fases**:

1. **Descubrimiento de puertos** — usa `nmap` con detección de versión (`-sV`). Si nmap no está disponible, degrada a un barrido rápido en `/dev/tcp` con los puertos comunes.
2. **Comparación contra CVEs** — extrae el banner/versión de cada puerto abierto y lo compara contra una base local de ~15 CVEs conocidas (vsftpd backdoor, EternalBlue, Apache path traversal, Redis sin auth, SambaCry, etc.).
3. **Pruebas activas** — para vectores clave lanza la comprobación real contra el objetivo:
   - Redis sin contraseña (`PING → PONG`)
   - Backdoor vsftpd 2.3.4 (puerto 6200)
   - Path traversal Apache (CVE-2021-41773 / 42013)
   - FTP anónimo
   - Telnet expuesto
   - EternalBlue MS17-010 (script de nmap)
   - Paneles HTTP con credenciales por defecto (Tomcat, phpMyAdmin)
4. **Veredicto** — puntúa cada hallazgo y concluye **SÍ / POSIBLE / BAJO** riesgo de acceso, listando la vía de explotación recomendada.

> **Necesita** `nmap` para el escaneo completo; `curl` y `nc` son opcionales (el script degrada con elegancia). Compatible con Linux y macOS.

---

## Uso

```bash
./autovulnscan.sh <IP_o_dominio> [puertos]
```

| Comando | Qué escanea |
|---------|-------------|
| `./autovulnscan.sh 192.168.1.50` | top 1000 puertos |
| `./autovulnscan.sh 192.168.1.50 -p-` | **todos los 65535 puertos** |
| `./autovulnscan.sh 10.0.0.7 "21,22,80,445,3306,6379"` | puertos concretos |

```bash
chmod +x autovulnscan.sh
./autovulnscan.sh 192.168.1.50 -p-
```

El reporte se guarda en `/tmp/autovulnscan_<host>_<timestamp>.txt`.

---

## Base de vulnerabilidades (local)

La base cubre servicios habituales con su versión límite, CVE, severidad y descripción del exploit:

| Puerto | Servicio | Versión límite | CVE |
|--------|----------|----------------|-----|
| 21 | vsftpd | 2.3.4 | CVE-2011-2523 (backdoor) |
| 21 | proftpd | 1.3.5 | CVE-2015-3306 (RCE) |
| 22 | openssh | 4.7 | CVE-2008-0166 (claves predecibles) |
| 22 | openssh | 7.6 | CVE-2018-15473 (enum de usuarios) |
| 80 | apache | 2.4.49 | CVE-2021-41773 (path traversal) |
| 80 | apache | 2.4.50 | CVE-2021-42013 (bypass) |
| 80 | nginx | 1.6.2 | CVE-2017-7529 (filtra memoria) |
| 445 | samba | 4.4.13 | CVE-2017-7494 (SambaCry) |
| 445 | smb | 4.4.13 | MS17-010 (EternalBlue) |
| 873 | rsync | 3.1.2 | CVE-2017-15994 |
| 3306 | mysql | 5.5.51 | CVE-2016-6662 (RCE) |
| 5432 | postgresql | 9.6.0 | CVE-2019-9193 |
| 6379 | redis | 5.9.9 | sin auth (shell) |
| 9200 | elasticsearch | 1.4.2 | CVE-2015-1427 (RCE) |
| 27017 | mongodb | 3.6.2 | sin auth |

---

## Estructura

```
.
├── README.md
└── autovulnscan.sh
```

---

## Licencia

MIT — usar bajo tu propia responsabilidad y con autorización.
