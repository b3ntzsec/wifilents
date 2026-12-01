# WiFi Lens

Analizador de seguridad WiFi para Windows, de **solo lectura**, con interfaz oscura moderna. Te dice qué tan segura es tu red, qué hay conectado y qué conviene corregir.

> Úsalo solo en tus redes o con permiso. WiFi Lens no prueba contraseñas, no captura tráfico y no incluye ninguna función de ataque.

## Qué hace

- **Resumen**: la red a la que estás conectado (señal, dBm, banda, canal, estándar, cifrado, velocidad del enlace), una **puntuación de seguridad única** para tu red (conexión + router) y la ocupación de canales 2.4 / 5 GHz.
- **Redes cercanas**: redes que ve Windows con señal, banda, canal, seguridad y riesgo, incluyendo WPS, modo mixto WPA/WPA2 y PMF leídos de lo que anuncia cada punto de acceso.
- **Redes guardadas**: perfiles WiFi que recuerda el equipo, si se conectan solos, qué seguridad aceptan y cuándo te conectaste por última vez.
- **Dispositivos**: lista de lo conectado a tu red local (IP, MAC, fabricante, tipo probable, puertos comunes abiertos). Clic derecho para renombrar, marcar como favorito, "Lo reconozco / No lo reconozco", copiar IP/MAC u olvidar.
- **Router**: puertos expuestos (Telnet, FTP, UPnP, TR-069...), panel web HTTP/HTTPS, UPnP, WPS, modo WPA, PMF y nombres de red de fábrica.
- **Velocidad**: latencia al router y a Internet (ping, jitter, pérdida) y descarga/subida contra `speed.cloudflare.com`.
- **Historial**: conexiones WiFi según el registro de eventos de Windows y calidad de señal guardada por la app.
- **Redes falsas (evil twin)**: avisa si alguien emite el nombre de una de tus redes desde un punto de acceso que no es tu router.
- **Alertas en la bandeja**: notificación de Windows cuando aparece un dispositivo nuevo o una posible red falsa.
- **Informe PDF** con puntuación, recomendaciones ordenadas por urgencia y el estado de la red.

## Requisitos

- Windows 10/11 con adaptador WiFi.
- [Node.js](https://nodejs.org) 20 o superior.

## Uso

```powershell
git clone https://github.com/b3ntzsec/wifilents.git
cd wifilents
npm install
node node_modules/electron/install.js   # descarga Electron si npm bloqueó su script de instalación
npm start
```

- **Versión web sin Electron**: `node server.js` (o doble clic en `iniciar.bat`) y abre `http://127.0.0.1:5178`.
- **Base de fabricantes**: `npm run oui` (o el botón en la pantalla Dispositivos) descarga la lista pública de fabricantes de MAC.

Al cerrar la ventana, la app sigue en la **bandeja del sistema** vigilando tu red. Clic derecho en el icono para escanear, activar/desactivar alertas, iniciar con Windows o salir.

## Niveles de riesgo

| Nivel | Ejemplos |
|---|---|
| Crítico | Red abierta sin cifrado, WEP, red falsa abierta con el nombre de tu red |
| Alto | WPA antiguo, TKIP, WPS activado, Telnet abierto, dispositivo que no reconoces |
| Medio | Modo mixto WPA/WPA2, UPnP activado, FTP, nombre de red de fábrica |
| Bajo | WPA2-AES (correcto, pero WPA3 es mejor), panel del router solo por HTTP |
| Info | MAC aleatoria desactivada, canal solapado o congestionado, señal débil, sin PMF |

## Privacidad

- Todo se queda en tu equipo. El servidor interno solo escucha en `127.0.0.1`.
- Los datos (dispositivos, historial, nombres, resultados de velocidad) se guardan en la carpeta `data/`, que está excluida de Git.
- Las únicas conexiones externas son el test de velocidad (Cloudflare) y la descarga opcional de la base pública de fabricantes de MAC (Wireshark / IEEE).

## Cómo funciona

- `netsh wlan` para interfaz, redes y perfiles (salida en español o inglés).
- `wlan.ps1`: API nativa `wlanapi.dll` para forzar escaneos y leer los *Information Elements* (WPS, RSN, PMF), y el registro de eventos `WLAN-AutoConfig` para el historial.
- Dispositivos: ping a la /24 local + tabla ARP + DNS/mDNS + 15 puertos TCP comunes.

| Archivo | Qué hace |
|---|---|
| `server.js` | Análisis y API local |
| `devices.js` | Escaneo de dispositivos |
| `router.js` | Revisión del router |
| `history.js` | Historial y calidad de señal |
| `speedtest.js` | Test de velocidad |
| `twins.js` | Detección de redes falsas |
| `wlan.js`, `wlan.ps1` | API nativa de WiFi de Windows |
| `main.js`, `preload.js` | App de escritorio (Electron): ventana, bandeja, alertas, PDF |
| `public/` | Interfaz, informe e iconos |

## Autor

[b3ntzsec](https://github.com/b3ntzsec)

## Licencia

[MIT](LICENSE)
