# Ayudante de WiFi Lens: habla con la API nativa de WiFi de Windows (wlanapi.dll).
#   -Action scan   : pide a Windows un escaneo nuevo de redes cercanas (tarda ~4 s)
#   -Action bss    : lista los puntos de acceso con sus "Information Elements" (para detectar WPS, WPA3, PMF...)
#   -Action events : historial de conexiones del registro de eventos de Windows
# Solo lectura: no se conecta ni cambia nada.
param([ValidateSet('scan', 'bss', 'events')][string]$Action = 'bss', [int]$Max = 3000)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

if ($Action -eq 'events') {
  $list = @()
  try {
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; Id = 8001, 8002, 8003 } -MaxEvents $Max
  } catch { $ev = @() }
  foreach ($e in $ev) {
    $d = @{}
    foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
    $list += [pscustomobject]@{
      t = $e.TimeCreated.ToUniversalTime().ToString('o'); id = $e.Id; ssid = $d.SSID; profile = $d.ProfileName
      phy = $d.PHYType; auth = $d.AuthenticationAlgorithm; cipher = $d.CipherAlgorithm
      reason = if ($d.Reason) { $d.Reason } else { $d.FailureReason }; mode = $d.ConnectionMode
    }
  }
  ConvertTo-Json -InputObject @($list) -Compress -Depth 3
  exit
}

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class WL {
  [DllImport("wlanapi.dll")] static extern int WlanOpenHandle(uint v, IntPtr r, out uint nv, out IntPtr h);
  [DllImport("wlanapi.dll")] static extern int WlanCloseHandle(IntPtr h, IntPtr r);
  [DllImport("wlanapi.dll")] static extern int WlanEnumInterfaces(IntPtr h, IntPtr r, out IntPtr list);
  [DllImport("wlanapi.dll")] static extern int WlanScan(IntPtr h, ref Guid g, IntPtr ssid, IntPtr ie, IntPtr r);
  [DllImport("wlanapi.dll")] static extern int WlanGetNetworkBssList(IntPtr h, ref Guid g, IntPtr ssid, int type, bool sec, IntPtr r, out IntPtr list);
  [DllImport("wlanapi.dll")] static extern void WlanFreeMemory(IntPtr p);

  static List<Guid> Ifaces(IntPtr h) {
    var res = new List<Guid>(); IntPtr p;
    if (WlanEnumInterfaces(h, IntPtr.Zero, out p) != 0) return res;
    int n = Marshal.ReadInt32(p);
    for (int i = 0; i < n; i++) {
      byte[] g = new byte[16]; Marshal.Copy(new IntPtr(p.ToInt64() + 8 + i * 532), g, 0, 16); res.Add(new Guid(g));
    }
    WlanFreeMemory(p); return res;
  }

  public static int Scan() {
    uint nv; IntPtr h; if (WlanOpenHandle(2, IntPtr.Zero, out nv, out h) != 0) return -1;
    int c = 0; foreach (var g in Ifaces(h)) { var gg = g; if (WlanScan(h, ref gg, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) == 0) c++; }
    WlanCloseHandle(h, IntPtr.Zero); return c;
  }

  public static List<object[]> Bss() {
    var res = new List<object[]>();
    uint nv; IntPtr h; if (WlanOpenHandle(2, IntPtr.Zero, out nv, out h) != 0) return res;
    foreach (var g in Ifaces(h)) {
      var gg = g; IntPtr p;
      if (WlanGetNetworkBssList(h, ref gg, IntPtr.Zero, 3, false, IntPtr.Zero, out p) != 0) continue;
      int n = Marshal.ReadInt32(p, 4);
      for (int i = 0; i < n; i++) {
        long e = p.ToInt64() + 8 + i * 360L;
        int ssidLen = Math.Min(32, Marshal.ReadInt32(new IntPtr(e)));
        byte[] ssid = new byte[ssidLen]; Marshal.Copy(new IntPtr(e + 4), ssid, 0, ssidLen);
        byte[] mac = new byte[6]; Marshal.Copy(new IntPtr(e + 40), mac, 0, 6);
        int rssi = Marshal.ReadInt32(new IntPtr(e + 56));
        int quality = Marshal.ReadInt32(new IntPtr(e + 60));
        int freq = Marshal.ReadInt32(new IntPtr(e + 92));
        int ieOff = Marshal.ReadInt32(new IntPtr(e + 352)), ieSize = Marshal.ReadInt32(new IntPtr(e + 356));
        byte[] ie = new byte[ieSize]; Marshal.Copy(new IntPtr(e + ieOff), ie, 0, ieSize);
        res.Add(new object[] { Convert.ToBase64String(ssid), BitConverter.ToString(mac).Replace("-", ":").ToLower(), rssi, quality, freq, Convert.ToBase64String(ie) });
      }
      WlanFreeMemory(p);
    }
    WlanCloseHandle(h, IntPtr.Zero); return res;
  }
}
'@

if ($Action -eq 'scan') {
  $n = [WL]::Scan()
  Start-Sleep -Seconds 4   # Windows tarda hasta ~4 s en completar el escaneo
  ConvertTo-Json -InputObject @{ interfaces = $n } -Compress
  exit
}

$out = foreach ($r in [WL]::Bss()) { [pscustomobject]@{ ssid = $r[0]; bssid = $r[1]; rssi = $r[2]; quality = $r[3]; freqKHz = $r[4]; ies = $r[5] } }
ConvertTo-Json -InputObject @($out) -Compress
