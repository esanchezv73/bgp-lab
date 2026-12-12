#!/usr/bin/env python3
"""
dashboard_exporter.py — exporta las mediciones del motor BGP al dashboard.

Por cada ciclo:
  1) escribe un archivo .json en el OUTBOX (escritura atómica, nunca se pierde un ciclo);
  2) un hilo en segundo plano envía los archivos pendientes por HTTP POST a la API
     (/api/ingest.php) con reintentos y backoff exponencial (store-and-forward).

Garantías:
  - El ciclo del motor NUNCA se bloquea ni falla por culpa del dashboard
    (export() solo escribe un archivo local; la red va en otro hilo).
  - Si el servidor web está caído, los archivos quedan en el outbox y se envían
    en orden cuando vuelve (la API es idempotente: reenviar no duplica).
  - Sin DASHBOARD_URL funciona en "modo archivo": solo genera los .json
    (para sincronizarlos con rsync/scp/otro mecanismo).
  - Solo usa la librería estándar.

Configuración (variables de entorno):
  DASHBOARD_URL               ej: http://dashboard.lab:8080/api/ingest.php   (vacío = solo archivos)
  DASHBOARD_API_KEY           misma clave que API_KEY del contenedor
  DASHBOARD_SOURCE            nombre del origen (default: core-router)
  DASHBOARD_OUTBOX_DIR        default: /var/lib/bgp_dashboard
  DASHBOARD_BATCH_SIZE        archivos por POST (default 50, máx 500)
  DASHBOARD_HTTP_TIMEOUT      segundos (default 10)
  DASHBOARD_MAX_OUTBOX_FILES  tope de pendientes; descarta los más viejos (default 20000 ≈ 7 días a 30 s)
  DASHBOARD_CA_BUNDLE         (HTTPS con certificado autofirmado) ruta al .crt a confiar; vacío = CAs del sistema
  DASHBOARD_KEEP_SENT_HOURS   horas que se conservan copias enviadas en sent/ (default 24; 0 = borrar al enviar)
"""
import ipaddress
import json
import logging
import math
import os
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("dashboard_exporter")

SCHEMA_VERSION = 1


# ----------------------------------------------------------------------
# Tabla de ASN (solo para el ENTORNO DE PRUEBAS)
# ----------------------------------------------------------------------
# Los ASN del laboratorio son de documentación (RFC 5398: 64496-64511 / 65536-65551) o
# privados (RFC 6996: 64512-65534): ningún servicio público los resuelve y mtr -z muestra
# AS???. Esta tabla IPv6 -> ASN los reemplaza. El motor la aplica SOLO con --test;
# en producción no se usa y el ASN sale de mtr -z (consulta DNS a Team Cymru).
DOC_ASN_TABLE: Dict[str, int] = {
    "2001:db8:210::1": 65000,   # router core
    "2001:db8:1::2":   65002,   # router provider1
    "2001:db8:3::2":   65100,   # router transit
    "2001:db8:5::2":   65150,   # router google
    "2001:db8:6::2":   65160,   # router cloudflare
}


def _norm_ip(value: Any) -> Optional[str]:
    """Forma canónica de una IP (2001:0db8::1 == 2001:db8:0:0:0:0:0:1); None si no es una IP."""
    try:
        return ipaddress.ip_address(str(value).strip()).compressed
    except ValueError:
        return None


def _parse_asn(value: Any) -> int:
    """65000, '65000' o 'AS65000' -> 65000. ValueError si no es un ASN válido."""
    text = str(value).strip().upper()
    if text.startswith("AS"):
        text = text[2:]
    asn = int(text)                      # ValueError si no es entero
    if not 1 <= asn <= 4294967295:
        raise ValueError(f"ASN fuera de rango: {value!r}")
    return asn


def normalize_asn_table(raw: Dict[str, Any]) -> Dict[str, int]:
    """Valida y normaliza {ip: asn}. Lanza ValueError con el dato inválido."""
    out: Dict[str, int] = {}
    for ip, asn in raw.items():
        key = _norm_ip(ip)
        if key is None:
            raise ValueError(f"dirección IP inválida en la tabla de ASN: {ip!r}")
        out[key] = _parse_asn(asn)
    return out


def load_asn_table(path: str) -> Dict[str, int]:
    """Lee un JSON {"2001:db8:1::2": 65002, ...} (el ASN puede ir como número o como 'AS65002')."""
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError("el archivo debe contener un objeto JSON {ip: asn}")
    return normalize_asn_table(raw)


def _mtr_asn(value: Any) -> Optional[str]:
    """ASN tal como lo informa mtr -z ('AS15169'); 'AS???' o vacío -> None (no resuelto)."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    return v if v and "?" not in v else None


# ----------------------------------------------------------------------
# Construcción del payload
# ----------------------------------------------------------------------
def _num(v: Any, ndigits: int = 3) -> Optional[float]:
    """float finito o None (NaN/inf/None/no numérico -> None). JSON válido siempre."""
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f):
        return None
    return round(f, ndigits)


def build_paths(
    reports: Dict[str, Tuple[Optional[str], Optional[Dict[str, Any]]]],
    asn_table: Optional[Dict[str, int]] = None,
) -> List[Dict[str, Any]]:
    """
    Saltos de la ruta MTR por destino, para el panel "estilo mtr" del dashboard.

    reports: {'dns1': ('2001:db8:700::53', <JSON completo de `mtr -j`>), 'dns2': (...)}
    asn_table: {ip_canónica: asn} ya normalizada (ver normalize_asn_table). Solo se pasa en el
      entorno de pruebas; tiene prioridad sobre lo que informe mtr. En producción va None y el
      ASN es el que resuelve mtr -z; si mtr no lo resolvió queda null y el panel muestra AS???.
    """
    out: List[Dict[str, Any]] = []
    for pid, (destination, report) in reports.items():
        try:
            hubs = report["report"]["hubs"]
        except (TypeError, KeyError):
            continue
        hops = []
        for n, hub in enumerate(hubs, start=1):
            try:
                hop_no = int(hub.get("count", n))
            except (TypeError, ValueError):
                hop_no = n
            loss = _num(hub.get("Loss%"), 2)
            no_reply = loss is not None and loss >= 100.0   # MTR reporta 0 ms sin respuesta: no es un dato real
            def ms(key: str) -> Optional[float]:
                return None if no_reply else _num(hub.get(key), 2)
            try:
                sent = int(hub.get("Snt")) if hub.get("Snt") is not None else None
            except (TypeError, ValueError):
                sent = None
            host = str(hub.get("host", "???"))
            asn = None
            if asn_table:
                known = asn_table.get(_norm_ip(host) or "")
                asn = f"AS{known}" if known is not None else None
            if asn is None:
                asn = _mtr_asn(hub.get("ASN"))
            hops.append({
                "hop": hop_no,
                "host": host,
                "asn": asn,
                "loss_pct": loss,
                "sent": sent,
                "last_ms": ms("Last"),
                "avg_ms": ms("Avg"),
                "best_ms": ms("Best"),
                "worst_ms": ms("Wrst"),
                "stdev_ms": ms("StDev"),
            })
        if hops:
            out.append({"id": pid, "destination": destination, "hops": hops})
    return out


def build_payload(
    metric: Dict[str, Any],
    targets_meta: List[Dict[str, Any]],
    source: str,
    event: Optional[Dict[str, Any]] = None,
    paths: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Convierte el dict `metric` (el mismo que va a TimescaleDB) en el JSON del dashboard.

    targets_meta: [{'id': 'peer', 'name': '...', 'address': '...', 'prefix': 'peer',
                    'thresholds': {'latency_warn':..,'latency_crit':..,'jitter_warn':..,'jitter_crit':..}}]
      donde `prefix` indica las claves del dict metric: <prefix>_latency_ms, <prefix>_jitter_ms, <prefix>_loss_pct.
    """
    ts = metric["time"]
    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ts_ms = int(ts.timestamp() * 1000)
    else:
        ts_ms = int(ts)

    targets = []
    for t in targets_meta:
        p = t["prefix"]
        loss = _num(metric.get(f"{p}_loss_pct"), 2)
        latency = _num(metric.get(f"{p}_latency_ms"))
        jitter = _num(metric.get(f"{p}_jitter_ms"))
        # MTR reporta Avg=0 con 100 % de pérdida: no es una latencia real, es ausencia de dato.
        if loss is not None and loss >= 100.0:
            latency = None
            jitter = None
        targets.append({
            "id": t["id"],
            "name": t["name"],
            "address": t.get("address"),
            "latency_ms": latency,
            "jitter_ms": jitter,
            "loss_pct": loss,
            "thresholds": t.get("thresholds", {}),
        })

    payload: Dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "source": source,
        "ts": ts_ms,
        "cycle": metric.get("cycle_number"),
        "targets": targets,
        "scores": {
            "score_dns1": _num(metric.get("score_dns1"), 4),
            "score_dns2": _num(metric.get("score_dns2"), 4),
            "max_score": _num(metric.get("max_score"), 4),
            "umbral_failover": _num(metric.get("umbral_failover"), 4),
            "umbral_retorno": _num(metric.get("umbral_retorno"), 4),
        },
        "state": {
            "active_provider": metric.get("current_provider"),
            "decision": metric.get("decision"),
            "quality_status": metric.get("quality_status"),
            "degradation_cycle": metric.get("degradation_cycle"),
            "immediate_failover": bool(metric.get("immediate_failover_triggered", False)),
        },
        "event": event,
    }
    if paths:
        payload["paths"] = paths
    return payload


# ----------------------------------------------------------------------
# Exportador (outbox + hilo de envío)
# ----------------------------------------------------------------------
class DashboardExporter:
    def __init__(
        self,
        url: Optional[str] = None,
        api_key: Optional[str] = None,
        outbox_dir: str = "/var/lib/bgp_dashboard",
        batch_size: int = 50,
        http_timeout: float = 10.0,
        max_outbox_files: int = 20000,
        keep_sent_hours: float = 24.0,
        flush_interval: float = 5.0,
        start_thread: bool = True,
        ca_bundle: Optional[str] = None,
    ):
        self.url = (url or "").strip() or None
        self.api_key = api_key or ""
        self.batch_size = max(1, min(500, int(batch_size)))
        self.http_timeout = http_timeout
        self.max_outbox_files = max_outbox_files
        self.keep_sent_s = keep_sent_hours * 3600
        self.flush_interval = flush_interval
        # Verificación TLS siempre activa; con ca_bundle se confía en ese certificado (lab autofirmado).
        self._ssl_ctx = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else None

        self.outbox = os.path.join(outbox_dir, "outbox")
        self.sent = os.path.join(outbox_dir, "sent")
        self.rejected = os.path.join(outbox_dir, "rejected")
        for d in (self.outbox, self.sent, self.rejected):
            os.makedirs(d, exist_ok=True)

        self._seq = 0
        self._writes = 0
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._backoff = 0.0
        self._next_try = 0.0
        self._thread: Optional[threading.Thread] = None

        if self.url and not self.api_key:
            log.warning("DASHBOARD_URL definido pero DASHBOARD_API_KEY vacío: la API rechazará los envíos (401)")
        if self.url and start_thread:
            self._thread = threading.Thread(target=self._run, name="dashboard-exporter", daemon=True)
            self._thread.start()
        log.info("Exportador dashboard: %s | outbox=%s",
                 self.url or "modo archivo (sin DASHBOARD_URL)", self.outbox)

    @classmethod
    def from_env(cls) -> "DashboardExporter":
        env = os.environ.get
        return cls(
            url=env("DASHBOARD_URL"),
            api_key=env("DASHBOARD_API_KEY"),
            outbox_dir=env("DASHBOARD_OUTBOX_DIR", "/var/lib/bgp_dashboard"),
            batch_size=int(env("DASHBOARD_BATCH_SIZE", "50")),
            http_timeout=float(env("DASHBOARD_HTTP_TIMEOUT", "10")),
            max_outbox_files=int(env("DASHBOARD_MAX_OUTBOX_FILES", "20000")),
            keep_sent_hours=float(env("DASHBOARD_KEEP_SENT_HOURS", "24")),
            ca_bundle=env("DASHBOARD_CA_BUNDLE") or None,
        )

    # -- API pública ----------------------------------------------------
    def export(self, payload: Dict[str, Any]) -> str:
        """Escribe el payload en el outbox (atómico) y despierta al hilo de envío. No bloquea en red."""
        with self._lock:
            self._seq += 1
            name = f"{payload['ts']:013d}_{int(payload.get('cycle') or 0):08d}_{self._seq % 1000:03d}.json"
        final = os.path.join(self.outbox, name)
        tmp = final + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, final)

        self._writes += 1
        if self._writes % 100 == 0:
            self._housekeeping()
        self._wake.set()
        return final

    def close(self, flush_timeout: float = 5.0) -> None:
        """Intenta vaciar el outbox una última vez y detiene el hilo."""
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout=flush_timeout)

    def flush(self) -> bool:
        """Envía todo lo pendiente ahora (síncrono). True si el outbox quedó vacío."""
        if not self.url:
            return False
        return self._flush_once()

    # -- Hilo de envío ----------------------------------------------------
    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(timeout=self.flush_interval)
            self._wake.clear()
            if time.monotonic() < self._next_try and not self._stop.is_set():
                continue
            try:
                ok = self._flush_once()
            except Exception:  # nunca matar el hilo
                log.exception("Error inesperado en el hilo del exportador")
                ok = False
            if ok:
                self._backoff = 0.0
                self._next_try = 0.0
            else:
                self._backoff = min(300.0, max(2.0, self._backoff * 2 or 2.0))
                self._next_try = time.monotonic() + self._backoff

    def _pending(self) -> List[str]:
        try:
            return sorted(n for n in os.listdir(self.outbox) if n.endswith(".json"))
        except FileNotFoundError:
            return []

    def _flush_once(self) -> bool:
        """Envía por lotes en orden cronológico. True = outbox vacío; False = falla transitoria."""
        while True:
            names = self._pending()[: self.batch_size]
            if not names:
                return True
            records: List[Dict[str, Any]] = []
            files: List[str] = []
            for n in names:
                path = os.path.join(self.outbox, n)
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        records.append(json.load(f))
                    files.append(n)
                except (OSError, ValueError) as e:
                    log.error("Archivo ilegible %s (%s): se mueve a rejected/", n, e)
                    self._move(n, self.rejected)
            if not records:
                continue

            status, body = self._post({"records": records})
            if status is None:
                log.warning("Dashboard inalcanzable (%s). %d archivos quedan en outbox; reintento en %.0fs",
                            body, len(self._pending()), min(300.0, max(2.0, self._backoff * 2 or 2.0)))
                return False
            if status in (200, 422):
                bad = {r.get("index"): r.get("error") for r in (body.get("rejected") or [])}
                for i, n in enumerate(files):
                    if i in bad:
                        log.error("API rechazó %s: %s", n, bad[i])
                        self._move(n, self.rejected)
                    else:
                        self._done(n)
                continue
            if status == 413 and self.batch_size > 1:
                self.batch_size = max(1, self.batch_size // 2)
                log.warning("API respondió 413: batch reducido a %d", self.batch_size)
                continue
            if status == 400 and len(files) > 1:
                self.batch_size = max(1, len(files) // 2)
                continue
            if status == 400:
                log.error("API rechazó %s (400): %s", files[0], body)
                self._move(files[0], self.rejected)
                continue
            if status in (401, 403):
                log.error("API key rechazada (HTTP %s). Revisá DASHBOARD_API_KEY. Los datos siguen en outbox.", status)
                self._backoff = max(self._backoff, 60.0)
                return False
            log.warning("API respondió HTTP %s: %s. Reintentando luego.", status, body)
            return False

    def _post(self, obj: Dict[str, Any]) -> Tuple[Optional[int], Any]:
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        req = urllib.request.Request(
            self.url, data=data, method="POST",
            headers={
                "Content-Type": "application/json",
                "X-API-Key": self.api_key,
                "User-Agent": "bgp-dashboard-exporter/1",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.http_timeout, context=self._ssl_ctx) as resp:
                return resp.status, self._json(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, self._json(e.read())
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return None, str(getattr(e, "reason", e))

    @staticmethod
    def _json(raw: bytes) -> Any:
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {"raw": raw[:200].decode("utf-8", "replace")}

    # -- Archivos -----------------------------------------------------------
    def _done(self, name: str) -> None:
        if self.keep_sent_s > 0:
            self._move(name, self.sent)
        else:
            try:
                os.remove(os.path.join(self.outbox, name))
            except FileNotFoundError:
                pass

    def _move(self, name: str, dest_dir: str) -> None:
        try:
            os.replace(os.path.join(self.outbox, name), os.path.join(dest_dir, name))
        except FileNotFoundError:
            pass

    def _housekeeping(self) -> None:
        """Acota el uso de disco: outbox (máx N), sent (por antigüedad), rejected (últimos 1000)."""
        try:
            pend = self._pending()
            excess = len(pend) - self.max_outbox_files
            if excess > 0:
                log.warning("Outbox excede %d archivos: se descartan los %d más viejos", self.max_outbox_files, excess)
                for n in pend[:excess]:
                    os.remove(os.path.join(self.outbox, n))
            cutoff = time.time() - self.keep_sent_s
            for n in os.listdir(self.sent):
                p = os.path.join(self.sent, n)
                if os.path.getmtime(p) < cutoff:
                    os.remove(p)
            rej = sorted(os.listdir(self.rejected))
            for n in rej[:-1000]:
                os.remove(os.path.join(self.rejected, n))
        except OSError as e:
            log.warning("Housekeeping del outbox falló: %s", e)
