#!/usr/bin/env python3
"""
BGP Failover Engine - v2.1: SCORING NORMALIZADO (RATIO-A-UMBRAL + CAP + SEVERIDAD)
✅ LÓGICA DE SCORING (reemplaza el modelo legacy ponderado sin normalizar):
├─ Normalización ratio-a-umbral por métrica: metric_norm = min(valor/umbral, cap)
├─ Cap = 3.0 (límite de influencia, no de medición)
├─ base_score = peer_norm*0.27 + dns_norm*0.50 + jitter_norm*0.23  (pesos suman 1)
├─ loss_norm agregado sobre ventana de confirmación (3 ciclos = 15 paquetes)
├─ jitter_norm TAMBIÉN agregado en ventana (3 ciclos) — v2.1: con n=5 paquetes
│   por ciclo el StDev es muy volátil; un solo pico dominaba el score (visto
│   en corrida real: ciclo 3 en Containerlab). Windowing + peso reducido
│   corrige esto.
├─ severity_multiplier = 1 + loss_norm  →  score_final = base_score * severity_multiplier
├─ Score independiente por DNS1 y DNS2, decisión usa max(score_dns1, score_dns2)
├─ umbral_failover = 1.10 | umbral_retorno = 0.80 (constantes universales,
│   válidas porque el score está normalizado: 1.0 = justo en el límite crítico)
├─ 3 ciclos de degradación sostenida (anti-flapping) — v2.4: el RETORNO ahora
│   exige la misma confirmación (3 ciclos), antes cambiaba en el primer ciclo
│   bueno, rompiendo la simetría de la especificación original.
└─ Bypass de seguridad: pérdida severa en UN solo ciclo → failover inmediato

✅ v2.9.1 — TimescaleDB IDÉNTICO con y sin actuador: una fila por ciclo y UN evento por failover/retorno, marcados
   en la fila del ciclo en que el motor DECIDIÓ. La fila de esa decisión se retiene en memoria hasta saber si el
   router cambió y entonces se escribe como la habría escrito la v2.8; el resultado del actuador (applied,
   reintentos, alertas, event_id) va solo al log y al dashboard. El resultado se resuelve al inicio del ciclo
   siguiente, antes de medir, y `cycle_number` pasó a ser el del ciclo del registro.
✅ v2.9 — ACTUADOR DE POLÍTICAS BGP (--actuator off|plan-only|enforce, default off).
   Cuando el motor decide un cambio de proveedor, pide al actuador (bgp_policy_actuator.py) que lo aplique en el
   router de core, en SEGUNDO PLANO (el ciclo de medición no se bloquea) y con timeout (90 s por defecto).
   El proveedor interno cambia SOLO si el actuador responde applied/no_change; cooldown/busy se reintentan en el
   ciclo siguiente; rolled_back/failed/timeout generan alerta (log + evento en el dashboard) y no cambian el estado.
   Credenciales del router por entorno (ACTUATOR_USER / ACTUATOR_PASSWORD), nunca por línea de comandos.
✅ v2.8 — CLI (argparse, ver --help): modo --test / --production. En --test los ASN de los saltos salen de la
   tabla de ASN de documentación (sin mtr -z); en --production no se usa esa tabla y se resuelven con mtr -z.
✅ v2.7 — quality_status 'warning' también cuando una métrica individual supera su umbral warning (antes casi inalcanzable).
✅ v2.3 — el dashboard recibe además los saltos completos de MTR (panel de ruta). MTR_ASLOOKUP=1 activa -z.
✅ v2.2 — DASHBOARD: además de TimescaleDB, cada ciclo genera un .json (outbox) que
   dashboard_exporter.py envía a la API del dashboard web con reintentos. Ver README.

✅ MONITOREO:
├─ Solo PROVIDER1 (peer + DNS1 + DNS2)
├─ MTR se ejecuta DOS veces por ciclo (DNS1 y DNS2) con fallback de peer
└─ Nueva tabla bgp_metrics_new (requiere migration_v2_scoring.sql aplicada)

⚠️ DECISIÓN DE DISEÑO EXPLÍCITA (heredada de la definición de fórmula acordada):
El jitter y la pérdida usados en el score son los del PATH a cada DNS
(dns1_stddev/dns2_stddev, dns1_loss/dns2_loss) — NO se promedian con el
jitter/pérdida del propio peer BGP. peer_avg es la única señal del peer que
entra al score. peer_jitter_ms y peer_loss_pct se siguen registrando en bruto
para que Etapa 3 (XGBoost) pueda evaluar empíricamente si deberían aportar.
"""
import os
import sys
import argparse
import time
import logging
import subprocess
import json
import re
import signal
import numpy as np
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, Optional, Tuple, List
from dataclasses import dataclass, field
from datetime import datetime, timezone

try:
    from timescaledb_client import TimescaleDBClient
    TIMESCALEDB_AVAILABLE = True
except ImportError:
    TIMESCALEDB_AVAILABLE = False
    logging.warning("⚠️ TimescaleDB client no disponible")

# ✅ v2.2 — Exportación al dashboard web (JSON). Opcional: si falta el módulo,
# el motor sigue funcionando exactamente igual que antes.
try:
    from dashboard_exporter import (DashboardExporter, build_payload, build_paths,
                                    DOC_ASN_TABLE, load_asn_table, normalize_asn_table)
    DASHBOARD_EXPORT_AVAILABLE = True
except ImportError:
    DASHBOARD_EXPORT_AVAILABLE = False
    logging.warning("⚠️ dashboard_exporter no disponible: no se exportará al dashboard")

try:
    from bgp_failover_config import (
        MTR_CONFIG, PEER_IPS, IP_VERSIONS,
        PROVIDERS, CYCLE_INTERVAL, POLICY_RULE_IDS
    )
except ImportError:
    # Configuración por defecto
    MTR_CONFIG = {'count': 5, 'timeout': 30, 'packet_size': 64, 'interval': 0.5}
    PEER_IPS = {
        'PROVIDER1': '2001:db8:1::2',
        'PROVIDER2': '2001:db8:2::2'
    }
    IP_VERSIONS = {'PROVIDER1': '6', 'PROVIDER2': '6'}
    PROVIDERS = ['PROVIDER1', 'PROVIDER2']
    CYCLE_INTERVAL = 30
    POLICY_RULE_IDS = {
        'EXPORT-TO-PROVIDER1': 1, 'EXPORT-TO-PROVIDER2': 2,
        'SET-LOCAL-PREF-PROVIDER1': 3, 'SET-LOCAL-PREF-PROVIDER2': 4
    }

# === CONFIGURACIÓN PRINCIPAL ===
TIMESCALEDB_ENABLED = True
TIMESCALEDB_HOST = 'timescaledb'
TIMESCALEDB_PORT = 5432
TIMESCALEDB_DB = 'bgp_failover_db'
TIMESCALEDB_USER = 'bgp_app'
TIMESCALEDB_PASSWORD = 'bgp_app_password'

# === EXPORTACIÓN AL DASHBOARD (v2.2) ===
# Se configura por variables de entorno (la API key no se hardcodea):
#   DASHBOARD_EXPORT_ENABLED=1|0   DASHBOARD_URL=http://host:8080/api/ingest.php
#   DASHBOARD_API_KEY=...          DASHBOARD_SOURCE=core-router
#   DASHBOARD_OUTBOX_DIR=/var/lib/bgp_dashboard   (ver dashboard_exporter.py)
# Sin DASHBOARD_URL el exportador solo genera los .json en el outbox ("modo archivo").
DASHBOARD_EXPORT_ENABLED = os.getenv('DASHBOARD_EXPORT_ENABLED', '1') == '1'
DASHBOARD_SOURCE = os.getenv('DASHBOARD_SOURCE', 'core-router')

# ✅ v2.3 — MTR con resolución de ASN (-z / --aslookup) para el panel de ruta del dashboard.
# Apagado por defecto: hace consultas DNS por salto y en un laboratorio sin salida a Internet
# o con ASN de documentación solo agrega espera (el panel muestra AS??? igual que mtr).
MTR_ASLOOKUP = os.getenv('MTR_ASLOOKUP', '0') == '1'

# ✅ v2.8 — Modo de ejecución y tabla estática de ASN (la fija main() según los flags).
#   production: ASN resueltos por mtr -z; NO se usa la tabla de documentación.
#   test:       ASN de documentación tomados de la tabla IPv6->ASN; mtr sin -z (no hay quién los resuelva).
ENGINE_VERSION = "2.9.1"
ENGINE_MODE = 'production'
ASN_STATIC_TABLE: Optional[Dict[str, int]] = None     # solo se carga en modo test

# ✅ v2.9 — Actuador de políticas BGP (lo fija main() según los flags --actuator*).
#   off        : v2.8 puro, el cambio de proveedor es solo interno/simulado (default; pruebas sin router).
#   plan-only  : invoca al actuador con --dry-run (calcula y registra qué haría; NO toca el router) y mantiene
#                el estado interno simulado como en off, pero pasando por el mismo flujo asíncrono.
#   enforce    : el actuador aplica el cambio en el router; el estado interno cambia solo si lo confirma.
ACTUATOR_MODE = 'off'
_ENGINE_DIR = os.path.dirname(os.path.abspath(__file__))
ACTUATOR_SCRIPT = os.path.join(_ENGINE_DIR, 'bgp_policy_actuator.py')
ACTUATOR_CONFIG = os.path.join(_ENGINE_DIR, 'actuator.toml')
ACTUATOR_PYTHON = sys.executable
ACTUATOR_TIMEOUT_S = 90                 # tope de una invocación (el apply real tarda ~17 s en el NE40)
ACTUATOR_PENDING_MAX_CYCLES = 4         # cuántos ciclos se reintenta un cooldown/busy antes de dar alerta
ACTUATOR_BACKOFF_CYCLES = 4             # tras una alerta no se piden cambios nuevos durante N ciclos
ACTUATOR_TRUTH_MAX_CYCLES = 6           # si el estado real no se puede leer en N ciclos, se da la solicitud por no aplicada
ACTUATOR_SYNC_EVERY_CYCLES = 2          # reintento de la lectura del estado real mientras hay incertidumbre

# === PARÁMETROS DE FAILOVER ===
SUSTAINED_DEGRADATION_CYCLES = 3

# ✅ v2.4 — el retorno ahora exige la misma confirmación sostenida que el
# failover (simetría explícita en la especificación original de la fórmula:
# "DURANTE 3 ciclos consecutivos" aplicaba a AMBAS direcciones). Se define
# como constante separada (no reutiliza SUSTAINED_DEGRADATION_CYCLES
# directamente) para permitir ventanas asimétricas en el futuro si se decide
# que el costo de un falso retorno amerita una confirmación más larga/corta
# que el de un falso failover.
RETURN_CONFIRMATION_CYCLES = 3

# ⚠️ Bypass de seguridad: pérdida en UN solo ciclo (no ventana) que dispara
# failover inmediato sin esperar los 3 ciclos de confirmación. Se mantiene el
# valor heredado del motor legacy (20.0%); queda abierto a revisión porque con
# el nuevo cap+multiplicador de severidad, la ruta "graduada" ya reacciona
# rápido a pérdida sostenida — este bypass es solo para el caso de corte total
# o casi total en un único ciclo.
IMMEDIATE_FAILOVER_LOSS_PCT = 20.0

# ✅ NORMALIZACIÓN — Etapa 1 (ratio-a-umbral)
CAP = 3.0                    # límite de influencia de cualquier métrica normalizada
LOSS_SLA_PCT = 1.0            # SLA contractual de pérdida de paquetes
LOSS_WINDOW_CYCLES = 3        # ventana de confirmación para agregar pérdida (15 paquetes)
JITTER_WINDOW_CYCLES = 3      # ventana para agregar jitter y amortiguar picos de un solo ciclo (n=5)

# ✅ UMBRALES CRÍTICOS (denominadores de la normalización)
PEER_THRESHOLDS = {
    'warning': 5.0,
    'critical': 10.0,   # umbral_critico usado en peer_norm = min(peer_avg/10, cap)
}

DNS_DESTINATIONS = {
    'DNS1': '2001:db8:700::53',
    'DNS2': '2001:db8:800::53',
}

DNS_THRESHOLDS = {
    'DNS1': {'warning': 15.0, 'critical': 30.0},   # dns1_norm = min(dns1_avg/30, cap)
    'DNS2': {'warning': 30.0, 'critical': 60.0},   # dns2_norm = min(dns2_avg/60, cap)
}

JITTER_THRESHOLDS = {
    'warning': 5.0,
    'critical': 10.0,   # jitterX_norm = min(dnsX_stddev/10, cap)
}

# ✅ PESOS DE SCORING v2.1 — dns_norm aumentado, jitter_norm reducido.
# Motivo (evidencia empírica, ciclos 3-5 de la corrida en Containerlab):
# con n=5 paquetes/ciclo, jitter (StDev) es muy volátil — un solo pico puede
# tocar el cap (3.0) y dominar el score aunque la latencia real (señal más
# estable) sea la que efectivamente indica degradación sostenida. Bajar el
# peso de jitter, junto con agregarlo en ventana (ver JITTER_WINDOW_CYCLES),
# evita que un pico de un solo ciclo domine o "enmascare" la tendencia real.
SCORING_WEIGHTS = {
    'peer': 0.27,
    'dns': 0.50,
    'jitter': 0.23,
}

# ✅ UMBRALES DE DECISIÓN — constantes universales porque el score está
# normalizado (1.0 = justo en el límite crítico ponderado)
UMBRAL_FAILOVER = 1.10   # 10% de margen sobre el límite crítico teórico
UMBRAL_RETORNO = 0.80    # banda de histéresis del 20% por debajo del límite

ROLLING_HISTORY_SIZE = 10


@dataclass
class LatencyMetrics:
    """Métricas de latencia para PROVIDER1 con DNS1 y DNS2 separados,
    más los componentes normalizados de la fórmula de scoring v2."""

    # --- Métricas crudas ---
    peer_avg: float
    peer_loss: float
    peer_stddev: float

    dns1_avg: float
    dns1_loss: float
    dns1_stddev: float

    dns2_avg: float
    dns2_loss: float
    dns2_stddev: float

    # --- Componentes normalizados (se completan en calculate_scores) ---
    peer_norm: float = 0.0
    dns1_norm: float = 0.0
    dns2_norm: float = 0.0
    jitter1_norm: float = 0.0
    jitter2_norm: float = 0.0

    jitter1_window_ms: float = 0.0
    jitter2_window_ms: float = 0.0

    loss1_window_pct: float = 0.0
    loss2_window_pct: float = 0.0
    loss1_norm: float = 0.0
    loss2_norm: float = 0.0

    base_score_dns1: float = 0.0
    base_score_dns2: float = 0.0
    severity_multiplier_dns1: float = 1.0
    severity_multiplier_dns2: float = 1.0

    score_dns1: float = 0.0
    score_dns2: float = 0.0
    max_score: float = 0.0

    scores_ready: bool = False   # evita usar scores antes de calculate_scores()

    def is_healthy(self, include_peer: bool = True) -> bool:
        """
        Bypass de seguridad: pérdida severa en un solo ciclo (sin ventana).

        ⚠️ v2.6 — include_peer=False SOLO se usa desde el bypass de seguridad
        cuando el proveedor activo es PROVIDER2. El nodo de monitoreo puede
        medir el peer de PROVIDER1 sin importar la ruta activa (está en un
        segmento no afectado por el failover), así que peer_loss SIGUE siendo
        una señal válida — el problema no es que sea irrelevante, sino que el
        bypass, al detectar peer_loss alto, saltaría "al otro proveedor": si
        ya estamos en PROVIDER2, eso significa saltar directo hacia PROVIDER1
        (el standby) precisamente cuando se acaba de detectar que está roto.
        dns1_loss/dns2_loss no tienen este problema: viajan por el ruteo BGP
        vigente y siempre reflejan el path realmente activo.
        """
        peer_ok = (self.peer_loss < IMMEDIATE_FAILOVER_LOSS_PCT) if include_peer else True
        return (
            peer_ok and
            self.dns1_loss < IMMEDIATE_FAILOVER_LOSS_PCT and
            self.dns2_loss < IMMEDIATE_FAILOVER_LOSS_PCT
        )

    @property
    def has_peer_warning(self) -> bool:
        return self.peer_avg >= PEER_THRESHOLDS['warning']

    @property
    def has_peer_critical(self) -> bool:
        return self.peer_avg >= PEER_THRESHOLDS['critical']

    @property
    def has_dns1_warning(self) -> bool:
        return self.dns1_avg >= DNS_THRESHOLDS['DNS1']['warning']

    @property
    def has_dns1_critical(self) -> bool:
        return self.dns1_avg >= DNS_THRESHOLDS['DNS1']['critical']

    @property
    def has_dns2_warning(self) -> bool:
        return self.dns2_avg >= DNS_THRESHOLDS['DNS2']['warning']

    @property
    def has_dns2_critical(self) -> bool:
        return self.dns2_avg >= DNS_THRESHOLDS['DNS2']['critical']

    @property
    def has_jitter1_critical(self) -> bool:
        return self.dns1_stddev >= JITTER_THRESHOLDS['critical']

    @property
    def has_jitter2_critical(self) -> bool:
        return self.dns2_stddev >= JITTER_THRESHOLDS['critical']

    @property
    def has_packet_loss(self) -> bool:
        return self.peer_loss > 0.0 or self.dns1_loss > 0.0 or self.dns2_loss > 0.0

    def has_individual_critical_breach(self) -> bool:
        """
        ✅ v2.2 — Detección de breach individual sostenido.

        El score ponderado (base_score) diluye cualquier señal aislada: si solo
        UNA métrica está por encima de su umbral crítico y las demás sanas, el
        score total puede quedar muy por debajo de umbral_failover aunque esa
        métrica esté claramente en zona crítica (evidencia empírica: DNS1 a
        34-35ms sostenido, 3 ciclos, con base_score máximo de 0.88 vs umbral
        1.10 — ver CHANGELOG).

        Esta property es independiente del promedio ponderado: cualquier
        *_norm >= 1.0 (es decir, la métrica cruda ya superó su propio umbral
        crítico) cuenta como breach, sin importar el peso que tenga en la
        fórmula compuesta. Requiere scores_ready=True (llamar después de
        calculate_scores()).

        v2.6: peer_norm se incluye SIEMPRE (a diferencia de is_healthy, que sí
        distingue dirección para el bypass) — el nodo de monitoreo mide el
        peer de PROVIDER1 sin importar la ruta activa, y esta señal es
        justamente la que gatea el retorno a PROVIDER1 mientras estamos en
        PROVIDER2. Ver is_healthy() para la única excepción real (el bypass).
        """
        if not self.scores_ready:
            return False
        return (
            self.peer_norm >= 1.0 or
            self.dns1_norm >= 1.0 or
            self.dns2_norm >= 1.0 or
            self.jitter1_norm >= 1.0 or
            self.jitter2_norm >= 1.0
        )

    def warning_detail(self) -> str:
        """
        ✅ v2.7 — Métricas que ya superaron su umbral WARNING (sin importar el peso que
        tengan en el score). Usa las MISMAS magnitudes que el score:
        latencia del ciclo, jitter agregado en ventana y pérdida agregada en ventana.

        Existía has_*_warning para latencia pero NADIE las usaba, y no había equivalente
        para jitter: el estado 'warning' solo dependía de max_score >= UMBRAL_RETORNO, que
        con warning = 50 % del crítico exige que TODAS las métricas estén a ~80 % del
        crítico a la vez (ver CHANGELOG v2.7).
        """
        if not self.scores_ready:
            return ""
        w = []
        if self.peer_avg >= PEER_THRESHOLDS['warning']:
            w.append(f"peer({self.peer_avg:.1f}ms)")
        if self.dns1_avg >= DNS_THRESHOLDS['DNS1']['warning']:
            w.append(f"dns1({self.dns1_avg:.1f}ms)")
        if self.dns2_avg >= DNS_THRESHOLDS['DNS2']['warning']:
            w.append(f"dns2({self.dns2_avg:.1f}ms)")
        if self.jitter1_window_ms >= JITTER_THRESHOLDS['warning']:
            w.append(f"jitter1({self.jitter1_window_ms:.1f}ms)")
        if self.jitter2_window_ms >= JITTER_THRESHOLDS['warning']:
            w.append(f"jitter2({self.jitter2_window_ms:.1f}ms)")
        if self.peer_loss > 0.0:
            w.append(f"peer_loss({self.peer_loss:.0f}%)")
        if self.loss1_window_pct > 0.0:
            w.append(f"loss1({self.loss1_window_pct:.1f}%)")
        if self.loss2_window_pct > 0.0:
            w.append(f"loss2({self.loss2_window_pct:.1f}%)")
        return ", ".join(w)

    def has_individual_warning(self) -> bool:
        return bool(self.warning_detail())

    def individual_breach_detail(self) -> str:
        """Nombra cuál(es) métrica(s) están en breach individual, para logging/DB."""
        if not self.scores_ready:
            return ""
        breaches = []
        if self.peer_norm >= 1.0:
            breaches.append(f"peer({self.peer_avg:.1f}ms)")
        if self.dns1_norm >= 1.0:
            breaches.append(f"dns1({self.dns1_avg:.1f}ms)")
        if self.dns2_norm >= 1.0:
            breaches.append(f"dns2({self.dns2_avg:.1f}ms)")
        if self.jitter1_norm >= 1.0:
            breaches.append(f"jitter1({self.jitter1_window_ms:.1f}ms)")
        if self.jitter2_norm >= 1.0:
            breaches.append(f"jitter2({self.jitter2_window_ms:.1f}ms)")
        return ", ".join(breaches)

    def calculate_scores(
        self,
        loss1_window_pct: float,
        loss2_window_pct: float,
        jitter1_window_ms: float,
        jitter2_window_ms: float,
    ):
        """
        ✅ Fórmula de scoring v2.1 (ratio-a-umbral + cap + severidad por pérdida
        + jitter agregado en ventana).

        1. Normalización:      metric_norm = min(valor / umbral_critico, cap)
        2. Score base:         base_score = peer_norm*0.27 + dns_norm*0.50 + jitter_norm*0.23
        3. Severidad:          severity_multiplier = 1 + loss_norm
        4. Score final:        score = base_score * severity_multiplier

        loss1/2_window_pct y jitter1/2_window_ms deben venir ya agregados sobre
        la ventana de confirmación (LOSS_WINDOW_CYCLES / JITTER_WINDOW_CYCLES) —
        ver BGPFailoverEngine._compute_loss_windows() / _compute_jitter_windows().

        ⚠️ El jitter se agrega en ventana (no crudo de un solo ciclo) porque con
        n=5 paquetes por MTR, el StDev es muy volátil: un solo paquete con
        retardo anómalo puede tocar el cap y dominar el score, enmascarando
        tanto falsos positivos (spike aislado) como falsos negativos (score
        cae cuando el spike pasa, aunque la latencia siga degradada).
        """
        self.loss1_window_pct = loss1_window_pct
        self.loss2_window_pct = loss2_window_pct
        self.jitter1_window_ms = jitter1_window_ms
        self.jitter2_window_ms = jitter2_window_ms

        # --- 1. Normalización ratio-a-umbral ---
        self.peer_norm = min(self.peer_avg / PEER_THRESHOLDS['critical'], CAP)
        self.dns1_norm = min(self.dns1_avg / DNS_THRESHOLDS['DNS1']['critical'], CAP)
        self.dns2_norm = min(self.dns2_avg / DNS_THRESHOLDS['DNS2']['critical'], CAP)
        self.jitter1_norm = min(jitter1_window_ms / JITTER_THRESHOLDS['critical'], CAP)
        self.jitter2_norm = min(jitter2_window_ms / JITTER_THRESHOLDS['critical'], CAP)
        self.loss1_norm = min(loss1_window_pct / LOSS_SLA_PCT, CAP)
        self.loss2_norm = min(loss2_window_pct / LOSS_SLA_PCT, CAP)

        # --- 2. Score base (señales continuas, pesos suman 1) ---
        self.base_score_dns1 = (
            self.peer_norm * SCORING_WEIGHTS['peer'] +
            self.dns1_norm * SCORING_WEIGHTS['dns'] +
            self.jitter1_norm * SCORING_WEIGHTS['jitter']
        )
        self.base_score_dns2 = (
            self.peer_norm * SCORING_WEIGHTS['peer'] +
            self.dns2_norm * SCORING_WEIGHTS['dns'] +
            self.jitter2_norm * SCORING_WEIGHTS['jitter']
        )

        # --- 3. Multiplicador de severidad por pérdida (ventana) ---
        self.severity_multiplier_dns1 = 1 + self.loss1_norm
        self.severity_multiplier_dns2 = 1 + self.loss2_norm

        # --- 4. Score final por punto de medición ---
        self.score_dns1 = self.base_score_dns1 * self.severity_multiplier_dns1
        self.score_dns2 = self.base_score_dns2 * self.severity_multiplier_dns2
        self.max_score = max(self.score_dns1, self.score_dns2)

        self.scores_ready = True


# ======================================================================
# v2.9 — Cliente del actuador de políticas BGP
# ======================================================================
def _clip(text: Any, n: int = 250) -> str:
    t = " ".join(str(text).split())
    return t if len(t) <= n else t[: n - 1] + "…"


def parse_actuator_json(out: str) -> Optional[Dict[str, Any]]:
    """El actuador imprime UN documento JSON en stdout (los logs van a stderr)."""
    out = (out or "").strip()
    if not out:
        return None
    for candidate in (out, out[out.find("{"): out.rfind("}") + 1] if "{" in out else ""):
        try:
            data = json.loads(candidate)
            return data if isinstance(data, dict) else None
        except ValueError:
            continue
    return None


class ActuatorClient:
    """
    Invoca bgp_policy_actuator.py como PROCESO HIJO (nunca importándolo): el actuador sigue siendo independiente,
    con su propio candado, historial, interruptor de apagado y rollback.

    - Credenciales: el hijo hereda ACTUATOR_USER / ACTUATOR_PASSWORD del entorno del motor. Nunca van en argv
      (la línea de comandos es visible con `ps`) ni se escriben en los logs.
    - Timeout: si el actuador no termina, se lo termina (SIGTERM al grupo, luego SIGKILL). Con commit_mode=trial el
      router revierte solo si el cambio no llegó a confirmarse.
    - Devuelve SIEMPRE un dict con 'status' (applied, no_change, planned, rejected, rolled_back, failed, busy) o,
      si falló el propio motor al invocarlo, 'timeout' / 'error'. No lanza excepciones.
    """

    def __init__(self, script: str, config: str, timeout: float = 90.0,
                 python: Optional[str] = None, dry_run: bool = False):
        self.script, self.config, self.timeout = script, config, float(timeout)
        self.python = python or sys.executable
        self.dry_run = dry_run

    def _cmd(self, args: List[str]) -> List[str]:
        return [self.python, self.script, '--config', self.config] + args

    @staticmethod
    def _terminate(proc: subprocess.Popen) -> None:
        for sig, wait_s in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
            try:
                os.killpg(proc.pid, sig)
            except (ProcessLookupError, PermissionError):
                return
            try:
                proc.wait(timeout=wait_s)
                return
            except subprocess.TimeoutExpired:
                continue

    def _run(self, args: List[str]) -> Dict[str, Any]:
        t0 = time.monotonic()
        try:
            proc = subprocess.Popen(self._cmd(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, start_new_session=True, env=os.environ.copy())
        except OSError as e:
            return {'status': 'error', 'reason_code': 'no_se_pudo_ejecutar', 'detail': f'{type(e).__name__}: {e}'}
        try:
            out, err = proc.communicate(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            self._terminate(proc)
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass
            return {'status': 'timeout', 'reason_code': 'timeout_motor',
                    'detail': f'el actuador no respondió en {self.timeout:.0f} s (proceso terminado)',
                    'duration_s': round(time.monotonic() - t0, 1)}
        res = parse_actuator_json(out)
        if res is None:
            res = {'status': 'error', 'reason_code': 'salida_no_interpretable',
                   'detail': _clip((err or out or f'código de salida {proc.returncode}')[-300:], 200)}
        res['exit_code'] = proc.returncode
        res.setdefault('duration_s', round(time.monotonic() - t0, 1))
        return res

    def apply(self, target_state: str, event_id: str, reason: str) -> Dict[str, Any]:
        args = ['apply', '--state', target_state, '--event-id', event_id, f'--reason={_clip(reason, 200)}']
        if self.dry_run:
            args.append('--dry-run')
        return self._run(args)

    def status(self) -> Dict[str, Any]:
        return self._run(['status'])


# Clasificación del resultado del actuador (contrato: LEEME-ACTUADOR.md, "Códigos de salida")
RETRY_REASON_CODES = ('cooldown',)


def classify_actuator_result(res: Dict[str, Any], dry_run: bool = False) -> Tuple[str, str]:
    """
    -> (tipo, texto). tipo:
       ok     : applied / no_change (en plan-only también planned) → el estado interno puede cambiar
       retry  : busy / rejected(cooldown) → reintentar en el ciclo siguiente
       alert  : rolled_back, failed, timeout, error, rejected(otro motivo), planned en enforce → NO cambiar el estado
    """
    status = str(res.get('status', 'error'))
    code = res.get('reason_code')
    detail = res.get('detail')
    dur = res.get('duration_s')
    text = f"actuador {status}"
    if code:
        text += f" [{code}]"
    if detail:
        text += f": {_clip(detail, 120)}"
    if isinstance(dur, (int, float)):
        text += f" ({dur:.1f} s)"
    if status in ('applied', 'no_change'):
        return 'ok', text
    if status == 'planned':
        return ('ok', text + " — plan-only: el router NO fue modificado") if dry_run else (
            'alert', text + " — el actuador está en plan-only en su TOML; usar mode=\"enforce\" allí o --actuator plan-only")
    if status == 'busy' or (status == 'rejected' and code in RETRY_REASON_CODES):
        return 'retry', text
    return 'alert', text


class BGPFailoverEngine:
    """Motor de failover BGP con monitoreo DNS1/DNS2 (MTR doble con fallback)
    y scoring normalizado v2."""

    def __init__(self):
        self.ts_client = None
        self.provider_asn_map = {}
        self.provider_peer_ip_map = {}

        # Historial para rolling stats y ventana de pérdida
        self.metrics_history: List[LatencyMetrics] = []

        # ✅ v2.3 — último reporte MTR completo por destino (saltos) para el dashboard
        self.last_mtr_reports: Dict[str, Tuple[Optional[str], Optional[Dict[str, Any]]]] = {}

        # Estado del failover
        self.cycle_count = 1
        self.current_primary_provider = 'PROVIDER1'
        self.degradation_counter = 0
        self.improvement_counter = 0   # ✅ v2.4 — contador simétrico para retorno sostenido

        # ✅ v2.9 — actuador de políticas BGP (estado del flujo asíncrono)
        self.actuator: Optional[ActuatorClient] = None
        self._actuator_pool: Optional[ThreadPoolExecutor] = None
        self._actuator_future = None
        self._actuator_job: Optional[Dict[str, Any]] = None
        self._req: Optional[Dict[str, Any]] = None              # solicitud al actuador sin resolver (inflight|retry|truth)
        self._held_rows: List[Dict[str, Any]] = []              # filas de TimescaleDB retenidas hasta conocer el resultado
        self._dash_events: List[Dict[str, Any]] = []            # eventos del actuador: SOLO para el dashboard
        self.actuator_block_until = 0         # ciclo hasta el cual no se piden cambios (backoff tras alerta)
        self.actuator_needs_sync = False      # estado real del router incierto → leerlo antes de decidir
        self.actuator_next_sync_cycle = 0
        self._sync_alert_sent = False
        if ACTUATOR_MODE != 'off':
            self.actuator = ActuatorClient(ACTUATOR_SCRIPT, ACTUATOR_CONFIG, ACTUATOR_TIMEOUT_S,
                                           ACTUATOR_PYTHON, dry_run=(ACTUATOR_MODE == 'plan-only'))
            self._actuator_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix='actuator')

        # Inicializar TimescaleDB
        if TIMESCALEDB_ENABLED and TIMESCALEDB_AVAILABLE:
            try:
                self.ts_client = TimescaleDBClient(
                    host=TIMESCALEDB_HOST,
                    port=TIMESCALEDB_PORT,
                    database=TIMESCALEDB_DB,
                    user=TIMESCALEDB_USER,
                    password=TIMESCALEDB_PASSWORD
                )
                logging.info("✅ TimescaleDB Client inicializado")
                self._load_provider_config()
                self.cycle_count = self._load_last_cycle_number()
                self.current_primary_provider = self._load_current_provider()
            except Exception as e:
                logging.error(f"❌ Error inicializando TimescaleDB: {e}")
                self.ts_client = None

        # ✅ v2.2 — Exportador al dashboard (independiente de TimescaleDB)
        self.dashboard_exporter = None
        self.dashboard_targets = self._dashboard_targets_meta()
        if DASHBOARD_EXPORT_ENABLED and DASHBOARD_EXPORT_AVAILABLE:
            try:
                self.dashboard_exporter = DashboardExporter.from_env()
            except Exception as e:
                logging.error(f"❌ Error inicializando exportador del dashboard: {e}")
                self.dashboard_exporter = None

        logging.info("🚀 Engine inicializado (scoring v2 - ratio-a-umbral):")
        logging.info(f"   Ciclo actual: {self.cycle_count}")
        logging.info(f"   Provider actual: {self.current_primary_provider}")
        logging.info(f"   🛠️ Actuador BGP: {ACTUATOR_MODE}")
        logging.info(f"   🎯 Umbral Failover: {UMBRAL_FAILOVER} | Umbral Retorno: {UMBRAL_RETORNO}")
        logging.info(f"   📏 Cap: {CAP} | SLA pérdida: {LOSS_SLA_PCT}% | Ventana pérdida: {LOSS_WINDOW_CYCLES} ciclos")
        logging.info(f"   📊 Peer critical: {PEER_THRESHOLDS['critical']}ms")
        logging.info(f"   📊 DNS1 critical: {DNS_THRESHOLDS['DNS1']['critical']}ms | "
                     f"DNS2 critical: {DNS_THRESHOLDS['DNS2']['critical']}ms")
        logging.info(f"   📊 Jitter critical: {JITTER_THRESHOLDS['critical']}ms")
        logging.info(f"   📊 Pesos: {SCORING_WEIGHTS}")

    # ------------------------------------------------------------------
    # Carga de configuración / estado previo desde TimescaleDB
    # ------------------------------------------------------------------
    def _load_provider_config(self):
        try:
            if not self.ts_client or not self.ts_client.conn:
                return
            cur = self.ts_client.conn.cursor()
            cur.execute("SELECT provider, peer_asn, peer_ip FROM provider_config")
            for provider, asn, peer_ip in cur.fetchall():
                self.provider_asn_map[provider] = asn
                self.provider_peer_ip_map[provider] = peer_ip
            cur.close()
            logging.info(f"✅ Configuración de {len(self.provider_asn_map)} providers cargada")
        except Exception as e:
            logging.error(f"❌ Error cargando provider_config: {e}")

    def _load_last_cycle_number(self) -> int:
        try:
            if not self.ts_client or not self.ts_client.conn:
                return 1
            cur = self.ts_client.conn.cursor()
            cur.execute("SELECT COALESCE(MAX(cycle_number), 0) FROM bgp_metrics_new")
            last_cycle = cur.fetchone()[0]
            cur.close()
            next_cycle = last_cycle + 1
            logging.info(f"✅ Último ciclo en BD: {last_cycle} → Próximo: {next_cycle}")
            return next_cycle
        except Exception as e:
            logging.error(f"⚠️ Error leyendo cycle_number: {e}")
            return 1

    def _load_current_provider(self) -> str:
        try:
            if not self.ts_client or not self.ts_client.conn:
                return "PROVIDER1"
            cur = self.ts_client.conn.cursor()
            cur.execute("""
                SELECT new_provider
                FROM bgp_failover_events
                ORDER BY event_id DESC
                LIMIT 1
            """)
            result = cur.fetchone()
            cur.close()
            if result:
                provider = result[0]
                logging.info(f"✅ Provider actual en BD: {provider}")
                return provider
            logging.info("ℹ️ No hay eventos previos, usando PROVIDER1")
            return "PROVIDER1"
        except Exception as e:
            logging.error(f"⚠️ Error leyendo provider actual: {e}")
            return "PROVIDER1"

    # ------------------------------------------------------------------
    # Medición (MTR)
    # ------------------------------------------------------------------
    def run_mtr(self, destination: str, ip_version: str) -> Optional[Dict[str, Any]]:
        try:
            cmd = [
                'mtr', f'-{ip_version}', '-n', '-j',
                '-c', str(MTR_CONFIG['count']),
                '-s', str(MTR_CONFIG['packet_size']),
                '-i', str(MTR_CONFIG['interval']),
                destination
            ]
            if MTR_ASLOOKUP:
                cmd.insert(1, '-z')
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=MTR_CONFIG['timeout']
            )
            if result.returncode == 0:
                return json.loads(result.stdout)
            logging.warning(f"⚠️ MTR a {destination} falló con código {result.returncode}: {result.stderr}")
            return None
        except Exception as e:
            logging.error(f"❌ Error ejecutando MTR a {destination}: {e}")
            return None

    def extract_metrics_single_dns(
        self,
        mtr_report: Dict[str, Any],
        dns_name: str,
        peer_fallback: Optional[Dict[str, float]] = None
    ) -> Optional[Dict[str, float]]:
        """Extrae peer + un DNS específico. Fallback de peer si no aparece en el hop."""
        try:
            hubs = mtr_report['report']['hubs']
            peer_ip = PEER_IPS['PROVIDER1']
            dns_ip = DNS_DESTINATIONS[dns_name]

            peer_hop = None
            dns_hop = None
            for hop in hubs:
                host = hop.get('host')
                if host == peer_ip:
                    peer_hop = hop
                elif host == dns_ip:
                    dns_hop = hop

            if not peer_hop:
                # 🔎 DIAGNÓSTICO: volcar los hops reales para identificar por qué
                # el peer configurado (peer_ip) nunca aparece en la traza a este
                # DNS. Útil para descartar ECMP / next-hop distinto / formato de
                # IP no coincidente. Quitar o bajar a DEBUG una vez diagnosticado.
                observed_hosts = [hop.get('host') for hop in hubs]
                logging.warning(
                    f"🔎 DIAGNÓSTICO: peer_ip esperado='{peer_ip}' NO está en hops de {dns_name}. "
                    f"Hops observados: {observed_hosts}"
                )
                if peer_fallback:
                    logging.info(f"ℹ️ Peer no encontrado en MTR a {dns_name}, usando fallback de DNS1")
                    peer_metrics = peer_fallback
                else:
                    logging.warning(f"⚠️ No se encontró hop peer ({peer_ip}) en MTR a {dns_name}")
                    return None
            else:
                peer_metrics = {
                    'peer_avg': float(peer_hop.get('Avg', float('inf'))),
                    'peer_loss': float(peer_hop.get('Loss%', 0.0)),
                    'peer_stddev': float(peer_hop.get('StDev', 0.0))
                }

            if not dns_hop:
                logging.warning(f"⚠️ No se encontró hop {dns_name} ({dns_ip})")
                return None

            return {
                'peer_avg': peer_metrics['peer_avg'],
                'peer_loss': peer_metrics['peer_loss'],
                'peer_stddev': peer_metrics['peer_stddev'],
                'dns_avg': float(dns_hop.get('Avg', float('inf'))),
                'dns_loss': float(dns_hop.get('Loss%', 0.0)),
                'dns_stddev': float(dns_hop.get('StDev', 0.0))
            }
        except Exception as e:
            logging.error(f"❌ Error extrayendo métricas para {dns_name}: {e}")
            return None

    def measure_provider_latency(self) -> Optional[LatencyMetrics]:
        """
        Ejecuta MTR dos veces (DNS1, DNS2) con fallback de peer y devuelve
        un LatencyMetrics con métricas CRUDAS únicamente. Los scores se
        calculan después, en should_switch_provider(), porque requieren la
        ventana de pérdida (que depende del historial ya actualizado).
        """
        ip_version = IP_VERSIONS.get('PROVIDER1', '6')
        self.last_mtr_reports = {}   # v2.3: nunca exportar saltos de un ciclo anterior

        logging.info(f"📡 Ejecutando MTR a DNS1 ({DNS_DESTINATIONS['DNS1']})...")
        mtr_dns1 = self.run_mtr(DNS_DESTINATIONS['DNS1'], ip_version)
        if not mtr_dns1:
            logging.error("❌ No se pudo obtener MTR a DNS1")
            return None

        metrics_dns1 = self.extract_metrics_single_dns(mtr_dns1, 'DNS1')
        if not metrics_dns1:
            logging.error("❌ No se pudieron extraer métricas de DNS1")
            return None

        peer_from_dns1 = {
            'peer_avg': metrics_dns1['peer_avg'],
            'peer_loss': metrics_dns1['peer_loss'],
            'peer_stddev': metrics_dns1['peer_stddev']
        }

        logging.info(f"📡 Ejecutando MTR a DNS2 ({DNS_DESTINATIONS['DNS2']})...")
        mtr_dns2 = self.run_mtr(DNS_DESTINATIONS['DNS2'], ip_version)
        if not mtr_dns2:
            logging.error("❌ No se pudo obtener MTR a DNS2")
            return None

        metrics_dns2 = self.extract_metrics_single_dns(mtr_dns2, 'DNS2', peer_fallback=peer_from_dns1)
        if not metrics_dns2:
            logging.error("❌ No se pudieron extraer métricas de DNS2")
            return None

        # v2.3: conservar los saltos completos de este ciclo (solo se exportan si el ciclo fue exitoso)
        self.last_mtr_reports = {
            'dns1': (DNS_DESTINATIONS['DNS1'], mtr_dns1),
            'dns2': (DNS_DESTINATIONS['DNS2'], mtr_dns2),
        }

        combined_metrics = LatencyMetrics(
            peer_avg=peer_from_dns1['peer_avg'],
            peer_loss=peer_from_dns1['peer_loss'],
            peer_stddev=peer_from_dns1['peer_stddev'],
            dns1_avg=metrics_dns1['dns_avg'],
            dns1_loss=metrics_dns1['dns_loss'],
            dns1_stddev=metrics_dns1['dns_stddev'],
            dns2_avg=metrics_dns2['dns_avg'],
            dns2_loss=metrics_dns2['dns_loss'],
            dns2_stddev=metrics_dns2['dns_stddev']
        )

        logging.info(
            f"📊 PROVIDER1 (crudo) - Peer: {combined_metrics.peer_avg:.2f}ms | "
            f"DNS1: {combined_metrics.dns1_avg:.2f}ms (loss {combined_metrics.dns1_loss:.1f}%) | "
            f"DNS2: {combined_metrics.dns2_avg:.2f}ms (loss {combined_metrics.dns2_loss:.1f}%)"
        )
        return combined_metrics

    # ------------------------------------------------------------------
    # Ventana de pérdida y rolling stats
    # ------------------------------------------------------------------
    def _compute_loss_windows(self) -> Tuple[float, float]:
        """
        Promedia dns1_loss/dns2_loss de los últimos LOSS_WINDOW_CYCLES ciclos
        (incluyendo el actual, ya en self.metrics_history). Como cada ciclo
        envía la misma cantidad de paquetes, el promedio simple equivale a
        paquetes_perdidos / paquetes_totales_en_la_ventana.
        """
        window = self.metrics_history[-LOSS_WINDOW_CYCLES:]
        loss1_window_pct = float(np.mean([m.dns1_loss for m in window]))
        loss2_window_pct = float(np.mean([m.dns2_loss for m in window]))
        return loss1_window_pct, loss2_window_pct

    def _compute_jitter_windows(self) -> Tuple[float, float]:
        """
        Promedia dns1_stddev/dns2_stddev de los últimos JITTER_WINDOW_CYCLES
        ciclos (incluyendo el actual). Amortigua picos de un solo ciclo
        producidos por el bajo tamaño de muestra de MTR (n=5 paquetes).
        """
        window = self.metrics_history[-JITTER_WINDOW_CYCLES:]
        jitter1_window_ms = float(np.mean([m.dns1_stddev for m in window]))
        jitter2_window_ms = float(np.mean([m.dns2_stddev for m in window]))
        return jitter1_window_ms, jitter2_window_ms

    # ------------------------------------------------------------------
    # Lógica de decisión
    # ------------------------------------------------------------------
    def should_switch_provider(self) -> Tuple[str, str, Optional[LatencyMetrics], bool, int, bool]:
        """
        1. Medir PROVIDER1 (peer + DNS1 + DNS2) → métricas crudas
        2. Agregar al historial y calcular ventana de pérdida/jitter
        3. Calcular scores normalizados (v2.1) sobre ese historial
        4. Bypass de seguridad: pérdida severa en un ciclo → failover inmediato
        5. Si estamos en PROVIDER2: evaluar retorno
        6. Si estamos en PROVIDER1: evaluar degradación sostenida (3 ciclos)

        ✅ v2.2 — degradación sostenida ahora dispara por DOS condiciones (OR):
          (a) max_score > umbral_failover           → degradación CONJUNTA
              (varias señales moderadamente elevadas a la vez)
          (b) has_individual_critical_breach         → degradación AISLADA
              (una sola métrica cruza su propio umbral crítico, aunque el
              promedio ponderado la diluya). Ver LatencyMetrics.
              has_individual_critical_breach para el porqué era necesario:
              un promedio ponderado por diseño no puede "ver" una señal única
              que se sale de rango si las demás están sanas.
        El retorno exige la condición inversa de AMBAS: max_score bajo Y
        ninguna métrica individual siga en breach — evita volver al provider
        primario mientras una señal puntual sigue crítica aunque el promedio
        ya luzca aceptable.

        ✅ v2.4 — el retorno ahora exige la MISMA confirmación sostenida que el
        failover (RETURN_CONFIRMATION_CYCLES, default 3 ciclos), en vez de
        cambiar en el primer ciclo que luzca bien. Usa un contador independiente
        (self.improvement_counter) para no mezclar el estado de "iba a fallar"
        con el de "iba a volver" — son máquinas de estado separadas que nunca
        están activas al mismo tiempo (una corre en PROVIDER1, la otra en
        PROVIDER2).

        ✅ v2.3 — fix de consistencia de datos: self.degradation_counter se
        resetea a 0 en el mismo ciclo en que dispara el failover (para que el
        PRÓXIMO ciclo arranque limpio). Si send_metrics_to_timescaledb() leyera
        self.degradation_counter directamente, la fila del ciclo que disparó el
        failover quedaría grabada con degradation_cycle=0 y
        sustained_degradation=False — perdiendo la evidencia justo en el
        registro más importante. Por eso esta función devuelve explícitamente
        `degradation_cycle_report` (el valor del contador EN EL MOMENTO de la
        decisión, antes de cualquier reset) y `sustained_report`, para que
        run_cycle() los persista tal cual, en vez de re-leer el estado mutable
        del engine después de que ya cambió.

        Devuelve: (new_provider, reason, metrics, immediate_trigger,
                   degradation_cycle_report, sustained_report)
        """
        metrics = self.measure_provider_latency()
        if not metrics:
            logging.error("❌ No se pudieron obtener métricas")
            return self.current_primary_provider, "Error de medición", None, False, 0, False

        # Historial + ventana de pérdida/jitter (debe ir antes de calcular scores)
        self.metrics_history.append(metrics)
        if len(self.metrics_history) > ROLLING_HISTORY_SIZE:
            self.metrics_history.pop(0)

        loss1_window_pct, loss2_window_pct = self._compute_loss_windows()
        jitter1_window_ms, jitter2_window_ms = self._compute_jitter_windows()
        metrics.calculate_scores(
            loss1_window_pct, loss2_window_pct, jitter1_window_ms, jitter2_window_ms
        )

        # ⚠️ v2.6 (corrección de v2.5) — el nodo de monitoreo está en un
        # segmento no afectado por el failover: puede medir el peer de
        # PROVIDER1 sin importar cuál sea la ruta activa. Eso significa que
        # peer SIEMPRE es una señal válida — el problema real no era "medir
        # un enlace irrelevante", sino que el BYPASS usaba esa señal para
        # decidir la DIRECCIÓN del switch sin considerar que "peer" es
        # siempre PROVIDER1 específicamente, nunca "el que esté activo".
        #
        # Mientras current_provider==PROVIDER2: si peer(=PROVIDER1, standby)
        # muestra pérdida severa, el bypass ORIGINAL saltaba de todos modos
        # "al otro proveedor" — es decir, directo hacia el enlace que
        # acabamos de detectar roto. Por eso el bypass (y SOLO el bypass)
        # excluye peer cuando no estamos en PROVIDER1: no tiene sentido huir
        # hacia el propio standby que está mostrando el problema.
        #
        # dns1_loss/dns2_loss NO tienen este problema — viajan por el ruteo
        # BGP vigente, así que siempre reflejan el path realmente activo,
        # sea cual sea el proveedor.
        #
        # En cambio, para la evaluación de RETORNO (¿ya se puede volver a
        # PROVIDER1?) y para quality_status/decision (etiquetas informativas),
        # peer SIGUE siendo relevante y medible siempre — ahí se usa
        # include_peer=True (default), sin excepción.
        include_peer_bypass = (self.current_primary_provider == 'PROVIDER1')

        logging.info("📈 Estado actual:")
        logging.info(f"   ⭐ Provider actual: {self.current_primary_provider}")
        logging.info(
            f"   📊 Score DNS1: {metrics.score_dns1:.3f} (base {metrics.base_score_dns1:.3f} × "
            f"sev {metrics.severity_multiplier_dns1:.2f}) | "
            f"Score DNS2: {metrics.score_dns2:.3f} (base {metrics.base_score_dns2:.3f} × "
            f"sev {metrics.severity_multiplier_dns2:.2f}) | Max: {metrics.max_score:.3f}"
        )
        logging.info(f"   🎯 Umbral Failover: {UMBRAL_FAILOVER} | Umbral Retorno: {UMBRAL_RETORNO}")
        if metrics.has_individual_critical_breach():
            logging.info(f"   ⚠️ Breach individual (métrica aislada sobre su crítico): {metrics.individual_breach_detail()}")

        # 1️⃣ Bypass de seguridad — pérdida severa en un solo ciclo
        if not metrics.is_healthy(include_peer_bypass):
            worst_loss = max(metrics.dns1_loss, metrics.dns2_loss, metrics.peer_loss if include_peer_bypass else 0.0)
            logging.warning(f"⚠️ Pérdida crítica en un ciclo: {worst_loss:.1f}% — bypass de seguridad")
            self.degradation_counter = 0
            self.improvement_counter = 0
            new_provider = 'PROVIDER2' if self.current_primary_provider == 'PROVIDER1' else 'PROVIDER1'
            return new_provider, f"Bypass de seguridad: pérdida {worst_loss:.1f}% en un ciclo", metrics, True, 0, False

        # 2️⃣ En PROVIDER2: evaluar retorno sostenido (simétrico al failover, v2.4)
        if self.current_primary_provider == 'PROVIDER2':
            # peer SÍ se incluye acá (include_peer=True, default): es la
            # señal de salud de PROVIDER1, el candidato a retorno — justo lo
            # que necesitamos para no volver antes de tiempo.
            can_improve = metrics.max_score < UMBRAL_RETORNO and not metrics.has_individual_critical_breach()

            if can_improve:
                self.improvement_counter += 1
                # 🔒 Capturar el valor EN ESTE momento (mismo criterio que degradation_cycle_report)
                improvement_cycle_report = self.improvement_counter
                logging.info(
                    f"⏱️ Mejora sostenida: {improvement_cycle_report}/{RETURN_CONFIRMATION_CYCLES} ciclos "
                    f"[max_score {metrics.max_score:.3f} < {UMBRAL_RETORNO}, sin breach individual]"
                )
                if improvement_cycle_report >= RETURN_CONFIRMATION_CYCLES:
                    logging.info(f"✅ RETORNO: {self.current_primary_provider} → PROVIDER1")
                    self.improvement_counter = 0   # reset para el próximo ciclo, ya reportado arriba
                    return (
                        'PROVIDER1',
                        f"Retorno sostenido: max_score {metrics.max_score:.3f} < {UMBRAL_RETORNO} "
                        f"({improvement_cycle_report}/{RETURN_CONFIRMATION_CYCLES})",
                        metrics, False, improvement_cycle_report, True
                    )
                return (
                    'PROVIDER2',
                    f"Mejora en progreso (max_score {metrics.max_score:.3f} < {UMBRAL_RETORNO}): "
                    f"{improvement_cycle_report}/{RETURN_CONFIRMATION_CYCLES}",
                    metrics, False, improvement_cycle_report, False
                )

            if self.improvement_counter > 0:
                logging.info(f"⚠️ Mejora interrumpida, contador de retorno reseteado")
            self.improvement_counter = 0
            reason = "breach individual persiste" if metrics.has_individual_critical_breach() else "max_score aún elevado"
            logging.info(f"⏳ Permanecer en PROVIDER2 ({reason})")
            return 'PROVIDER2', f"Condiciones no mejoradas ({reason})", metrics, False, 0, False

        # 3️⃣ En PROVIDER1: evaluar degradación sostenida (conjunta O aislada)
        joint_degradation = metrics.max_score > UMBRAL_FAILOVER
        isolated_breach = metrics.has_individual_critical_breach()

        if joint_degradation or isolated_breach:
            self.degradation_counter += 1
            # 🔒 Capturar el valor EN ESTE momento — es el que se persiste,
            # independientemente de si más abajo se resetea para el próximo ciclo.
            degradation_cycle_report = self.degradation_counter
            trigger_desc = (
                f"max_score {metrics.max_score:.3f} > {UMBRAL_FAILOVER}" if joint_degradation
                else f"breach individual: {metrics.individual_breach_detail()}"
            )
            logging.info(
                f"⏱️ Degradación sostenida: {degradation_cycle_report}/{SUSTAINED_DEGRADATION_CYCLES} ciclos "
                f"[{trigger_desc}]"
            )
            if degradation_cycle_report >= SUSTAINED_DEGRADATION_CYCLES:
                logging.info(f"🔄 FAILOVER: {self.current_primary_provider} → PROVIDER2")
                self.degradation_counter = 0   # reset para el próximo ciclo, ya reportado arriba
                return 'PROVIDER2', f"Degradación sostenida: {trigger_desc}", metrics, False, degradation_cycle_report, True
            return (
                self.current_primary_provider,
                f"Degradación en progreso ({trigger_desc}): {degradation_cycle_report}/{SUSTAINED_DEGRADATION_CYCLES}",
                metrics, False, degradation_cycle_report, False
            )

        if self.degradation_counter > 0:
            logging.info(f"✅ Condiciones normalizadas (score {metrics.max_score:.3f} <= {UMBRAL_FAILOVER}, sin breach individual), contador reseteado")
        self.degradation_counter = 0
        return self.current_primary_provider, "Condiciones estables", metrics, False, 0, False

    # ------------------------------------------------------------------
    # ✅ v2.9 — Actuador de políticas BGP
    #
    # REGLA DE ORO (v2.9.1): TimescaleDB guarda EXACTAMENTE lo mismo con y sin actuador:
    #   · una fila por ciclo (métricas crudas); el failover/retorno queda marcado en la fila del ciclo en que el
    #     motor DECIDIÓ (decision=failover|retorno, provider_changed=true) + UN evento en bgp_failover_events;
    #   · nada del actuador (resultado, event_id, reintentos, alertas) llega a TimescaleDB.
    # Como el actuador responde DESPUÉS de la decisión, la fila de ese ciclo se RETIENE en memoria (con las que
    # sigan, para conservar el orden) hasta saber si el router cambió; entonces se escribe tal cual la habría
    # escrito la v2.8. El resultado del actuador va solo al log y al dashboard. Además, el resultado se resuelve
    # AL INICIO del ciclo siguiente, antes de medir y evaluar, para que ese ciclo ya vea el proveedor nuevo.
    # ------------------------------------------------------------------
    @property
    def pending_switch(self) -> Optional[Dict[str, Any]]:
        """Solicitud al actuador que espera un reintento (cooldown/busy); None si no hay."""
        r = self._req
        return r if r is not None and r.get('state') == 'retry' else None

    @staticmethod
    def _to_actuator_state(provider: str) -> str:
        return provider.lower()                      # PROVIDER1 → provider1

    def _new_event_id(self, target: str) -> str:
        return f"eng-c{self.cycle_count}-{target.lower()}-{int(time.time())}"

    def sync_from_router(self) -> None:
        """Al arrancar: el estado real del router manda sobre el que cargó la BD (el motor pudo reiniciarse
        con el router ya en provider2, o alguien cambió la política a mano)."""
        if not self.actuator:
            return
        logging.info("🔎 Leyendo el estado real de las políticas en el router (actuador status)...")
        res = self.actuator.status()
        state = str(res.get('state', '')).lower()
        if res.get('status') == 'ok' and state in ('provider1', 'provider2'):
            real = state.upper()
            if real != self.current_primary_provider:
                logging.warning(f"⚠️ Estado interno ({self.current_primary_provider}) ≠ router ({real}): "
                                f"se adopta el del router")
                self.current_primary_provider = real
                self.degradation_counter = 0
                self.improvement_counter = 0
            else:
                logging.info(f"✅ Estado interno y router coinciden: {real}")
            self.actuator_needs_sync = False
        else:
            logging.error(f"❌ No se pudo leer el estado real del router ({classify_actuator_result(res)[1]}); "
                          f"no se pedirán cambios hasta poder leerlo")
            self.actuator_needs_sync = True

    def shutdown(self) -> None:
        """Salida ordenada: espera (acotado) a un apply en curso y vuelca a TimescaleDB las filas retenidas."""
        if self.actuator is not None:
            fut = self._actuator_future
            if fut is not None and not fut.done():
                logging.info(f"⏳ Esperando al actuador en curso (máx. {self.actuator.timeout + 10:.0f} s)...")
                try:
                    fut.result(timeout=self.actuator.timeout + 10)
                except Exception as e:
                    logging.warning(f"   sin resultado del actuador: {e}")
            done = self._collect_actuator()
            if done:
                self._handle_actuator_result(*done)
            if self._held_rows:
                logging.warning("⚠️ Cierre con un cambio sin resolver: la fila de esa decisión se registra sin cambio "
                                "(el estado se re-sincroniza con el router al reiniciar)")
                self._req = None
                self._release_held(False, None)
        if self._actuator_pool:
            self._actuator_pool.shutdown(wait=False)

    # --- envío de invocaciones -----------------------------------------------------------------------
    def _submit_apply(self, req: Dict[str, Any]) -> None:
        req['attempts'] = req.get('attempts', 0) + 1
        req['state'] = 'inflight'
        self._actuator_job = {'kind': 'apply', 'event_id': req['event_id'], 'target': req['target']}
        self._actuator_future = self._actuator_pool.submit(
            self.actuator.apply, self._to_actuator_state(req['target']), req['event_id'], req['reason'])
        logging.info(f"🛠️ Actuador ({ACTUATOR_MODE}): solicitando {self.current_primary_provider} → {req['target']} "
                     f"[evento {req['event_id']}, intento {req['attempts']}] — corre en segundo plano")

    def _submit_sync(self) -> None:
        self._actuator_job = {'kind': 'sync'}
        self._actuator_future = self._actuator_pool.submit(self.actuator.status)
        self.actuator_next_sync_cycle = self.cycle_count + ACTUATOR_SYNC_EVERY_CYCLES
        logging.info("🔎 Actuador: leyendo el estado real del router (segundo plano)")

    def _collect_actuator(self) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        fut = self._actuator_future
        if fut is None or not fut.done():
            return None
        job = self._actuator_job or {}
        self._actuator_future, self._actuator_job = None, None
        try:
            res = fut.result()
        except Exception as e:                     # no debería pasar: ActuatorClient no lanza
            res = {'status': 'error', 'reason_code': 'excepcion_motor', 'detail': f'{type(e).__name__}: {e}'}
        return job, res

    # --- persistencia en TimescaleDB (retención de filas) ----------------------------------------------
    def _persist_cycle(self, cycle_data: Dict[str, Any], metrics: LatencyMetrics, immediate_trigger: bool,
                       ts: datetime, request: bool = False) -> None:
        """Escribe la fila del ciclo en TimescaleDB, o la retiene si hay una solicitud al actuador sin resolver
        (así las filas salen en orden de ciclo y la de la decisión sale ya con su resultado definitivo)."""
        if self.actuator is not None and (request or self._held_rows):
            self._held_rows.append({'cycle_data': cycle_data, 'metrics': metrics,
                                    'immediate': immediate_trigger, 'ts': ts})
            return
        self.send_metrics_to_timescaledb(cycle_data, metrics, immediate_trigger, ts)

    def _release_held(self, changed: bool, target: Optional[str]) -> None:
        """Resuelve la fila retenida de la decisión y vuelca todas, en orden. Es lo ÚNICO que escribe en TimescaleDB
        tras una solicitud al actuador: la fila queda como la habría dejado la v2.8."""
        rows, self._held_rows = self._held_rows, []
        if not rows:
            return
        first = rows[0]
        cd = first['cycle_data']
        if changed:
            cd.update({'provider_changed': True, 'previous_provider': cd['current_provider'],
                       'new_provider': target})
        else:
            # la degradación/mejora sostenida existió, pero el router no cambió: no hay failover ni retorno
            cd['decision'] = self._determine_decision(first['metrics'], False, False, cd['degradation_cycle_report'])
        for r in rows:
            self.send_metrics_to_timescaledb(r['cycle_data'], r['metrics'], r['immediate'], r['ts'])

    # --- eventos solo para el dashboard ----------------------------------------------------------------
    def _queue_dash_event(self, etype: str, frm: Optional[str], to: Optional[str], reason: str) -> None:
        self._dash_events.append({'type': etype, 'from': frm, 'to': to, 'reason': _clip(reason)})

    # --- resolución de resultados ------------------------------------------------------------------------
    def _resolve_request(self, changed: bool, text: str) -> None:
        req, self._req = self._req, None
        cyc, cur = self.cycle_count, self.current_primary_provider
        tag = f"[{req['event_id']}]"
        if changed:
            target = req['target']
            self.switch_to_provider(target, req['reason'])
            self.degradation_counter = 0
            self.improvement_counter = 0
            self._release_held(True, target)
            logging.info(f"🔄 Cambio EFECTIVO confirmado: {cur} → {target} "
                         f"(decidido en el ciclo #{req['first_cycle']}, confirmado en el #{cyc}) — {text}")
            self._queue_dash_event(req['decision'], cur, target, f"{req['reason']} | {text} {tag}")
        else:
            self._release_held(False, None)
            self.actuator_block_until = cyc + ACTUATOR_BACKOFF_CYCLES
            logging.error(f"🚨 ALERTA actuador: {text} {tag} — el estado NO cambia (sigue {cur})")
            self._queue_dash_event('actuador', cur, req['target'], f"{text} {tag}")

    def _handle_sync_result(self, res: Dict[str, Any]) -> None:
        state = str(res.get('state', '')).lower()
        if res.get('status') == 'ok' and state in ('provider1', 'provider2'):
            real = state.upper()
            self.actuator_needs_sync, self._sync_alert_sent = False, False
            req = self._req
            if req is not None and req['state'] == 'truth':
                # resultado incierto del apply: el estado real del router dice si el cambio ocurrió
                self._resolve_request(real == req['target'],
                                      f"reconciliado con el router (estado real: {real})")
            elif real != self.current_primary_provider:
                logging.warning(f"⚠️ Estado interno ({self.current_primary_provider}) ≠ router ({real}): "
                                f"se adopta el del router")
                self._queue_dash_event('actuador', self.current_primary_provider, real,
                                       f"estado reconciliado con el router: {real}")
                self.current_primary_provider = real
                self.degradation_counter = 0
                self.improvement_counter = 0
            else:
                logging.info(f"✅ Estado real del router confirmado: {real}")
        elif not self._sync_alert_sent:
            self._sync_alert_sent = True
            text = "no se pudo leer el estado del router: " + classify_actuator_result(res)[1]
            logging.error(f"🚨 ALERTA actuador: {text}")
            self._queue_dash_event('actuador', self.current_primary_provider, None, text)

    def _handle_actuator_result(self, job: Dict[str, Any], res: Dict[str, Any]) -> None:
        if job.get('kind') == 'sync':
            return self._handle_sync_result(res)
        req = self._req
        if req is None:
            logging.warning("⚠️ Resultado del actuador sin solicitud pendiente: se ignora")
            return
        cyc = self.cycle_count
        kind, text = classify_actuator_result(res, self.actuator.dry_run)
        tag = f"[{req['event_id']}]"
        if kind == 'ok':
            self._resolve_request(True, text)
        elif kind == 'retry':
            age = cyc - req['first_cycle']
            if age >= ACTUATOR_PENDING_MAX_CYCLES:
                self._resolve_request(False, f"{text}; sin éxito tras {age} ciclos de reintentos")
            else:
                req['state'], req['retry_at'] = 'retry', cyc + 1       # no antes del ciclo siguiente (cooldown)
                logging.warning(f"⏳ {text}: se reintenta en el próximo ciclo "
                                f"(intento {req['attempts']}, ciclo {age + 1}/{ACTUATOR_PENDING_MAX_CYCLES})")
        elif res.get('status') in ('failed', 'timeout', 'error'):
            # el router pudo quedar en cualquiera de los dos estados: se lee el real antes de decidir nada
            req['state'], req['truth_since'] = 'truth', cyc
            self.actuator_needs_sync, self.actuator_next_sync_cycle = True, cyc
            logging.error(f"🚨 ALERTA actuador: {text} {tag} — resultado incierto, verificando el estado real")
            self._queue_dash_event('actuador', self.current_primary_provider, req['target'],
                                   f"{text} {tag}; resultado incierto, verificando el estado real del router")
        else:
            self._resolve_request(False, text)

    def _actuator_begin_cycle(self) -> None:
        """Inicio de cada ciclo, ANTES de medir y evaluar: resuelve lo pendiente para que este ciclo vea el
        proveedor vigente (igual que sin actuador) y lanza reintentos / lecturas de estado en segundo plano."""
        cyc = self.cycle_count
        fut = self._actuator_future
        if fut is not None and not fut.done():
            logging.info("⏳ El actuador sigue en curso: se espera su resultado antes de evaluar este ciclo")
            try:
                fut.result(timeout=self.actuator.timeout + 15)
            except Exception:
                pass
        done = self._collect_actuator()
        if done:
            self._handle_actuator_result(*done)

        req = self._req
        if req is not None and req['state'] == 'truth' and cyc - req['truth_since'] >= ACTUATOR_TRUTH_MAX_CYCLES:
            self._resolve_request(False, "no se pudo confirmar el estado real del router; se registra como no aplicado")
        if self._held_rows and self._req is None:               # salvaguarda: nunca dejar filas retenidas
            self._release_held(False, None)

        req = self._req
        if (req is not None and req['state'] == 'retry' and cyc >= req['retry_at']
                and self._actuator_job is None and not self.actuator_needs_sync):
            logging.info(f"🔁 Reintentando el cambio pendiente hacia {req['target']} [{req['event_id']}]")
            self._submit_apply(req)
        if self.actuator_needs_sync and self._actuator_job is None and cyc >= self.actuator_next_sync_cycle:
            self._submit_sync()

    def _actuator_decide(self, cycle_data: Dict[str, Any], decided_change: bool, new_provider: str,
                         reason: str, metrics: LatencyMetrics) -> bool:
        """Con una decisión de cambio: pide el cambio al actuador. Devuelve True si se hizo una solicitud nueva
        (la fila de este ciclo queda retenida hasta conocer el resultado)."""
        if not decided_change:
            return False
        cyc = self.cycle_count
        why = None
        if self._req is not None:
            why = "hay un cambio anterior sin resolver"
        elif self.actuator_needs_sync:
            why = "el estado real del router es incierto"
        elif cyc < self.actuator_block_until:
            why = f"el actuador está en backoff hasta el ciclo {self.actuator_block_until} (alerta reciente)"
        if why:
            logging.warning(f"⏸️ Cambio decidido pero {why}: no se solicita (las condiciones se reevalúan)")
            cycle_data['decision'] = self._determine_decision(metrics, False, False, cycle_data['degradation_cycle_report'])
            return False
        self._req = {'target': new_provider, 'reason': reason, 'decision': cycle_data['decision'],
                     'event_id': self._new_event_id(new_provider), 'first_cycle': cyc,
                     'attempts': 0, 'state': 'inflight'}
        self._submit_apply(self._req)
        return True

    def switch_to_provider(self, new_provider: str, reason: str):
        if new_provider == self.current_primary_provider:
            return
        logging.info(f"🔄 Cambiando de {self.current_primary_provider} a {new_provider}")
        self.current_primary_provider = new_provider

    # ------------------------------------------------------------------
    # Persistencia
    # ------------------------------------------------------------------
    def _build_metric_record(
        self, cycle_data: Dict[str, Any], metrics: LatencyMetrics, immediate_trigger: bool,
        timestamp: datetime
    ) -> Dict[str, Any]:
        """
        v2.2 — Registro completo del ciclo. Fuente ÚNICA para TimescaleDB y para el
        dashboard (mismos valores, mismo timestamp). Antes este dict se armaba inline
        dentro de send_metrics_to_timescaledb().
        """
        metric = {
            'time': timestamp,
            'provider': 'PROVIDER1',
            'peer_ip': self.provider_peer_ip_map.get('PROVIDER1', ''),
            'peer_asn': self.provider_asn_map.get('PROVIDER1'),
            # v2.9: el número del ciclo de ESTE registro (con actuador la fila puede escribirse más tarde)
            'cycle_number': cycle_data.get('cycle', self.cycle_count),
            'host': 'core-router',

            # Métricas crudas
            'peer_latency_ms': round(metrics.peer_avg, 2),
            'peer_jitter_ms': round(metrics.peer_stddev, 2),
            'peer_loss_pct': round(metrics.peer_loss, 2),
            'dns1_latency_ms': round(metrics.dns1_avg, 2),
            'dns1_jitter_ms': round(metrics.dns1_stddev, 2),
            'dns1_loss_pct': round(metrics.dns1_loss, 2),
            'dns2_latency_ms': round(metrics.dns2_avg, 2),
            'dns2_jitter_ms': round(metrics.dns2_stddev, 2),
            'dns2_loss_pct': round(metrics.dns2_loss, 2),

            # Componentes normalizados (Etapa 1 - v2)
            'peer_norm': round(metrics.peer_norm, 4),
            'dns1_norm': round(metrics.dns1_norm, 4),
            'dns2_norm': round(metrics.dns2_norm, 4),
            'jitter1_norm': round(metrics.jitter1_norm, 4),
            'jitter2_norm': round(metrics.jitter2_norm, 4),
            'jitter1_window_ms': round(metrics.jitter1_window_ms, 3),
            'jitter2_window_ms': round(metrics.jitter2_window_ms, 3),
            'loss1_window_pct': round(metrics.loss1_window_pct, 3),
            'loss2_window_pct': round(metrics.loss2_window_pct, 3),
            'loss1_norm': round(metrics.loss1_norm, 4),
            'loss2_norm': round(metrics.loss2_norm, 4),
            'base_score_dns1': round(metrics.base_score_dns1, 4),
            'base_score_dns2': round(metrics.base_score_dns2, 4),
            'severity_multiplier_dns1': round(metrics.severity_multiplier_dns1, 4),
            'severity_multiplier_dns2': round(metrics.severity_multiplier_dns2, 4),

            # Hiperparámetros vigentes (reproducibilidad del dataset ML)
            'weight_peer': SCORING_WEIGHTS['peer'],
            'weight_dns': SCORING_WEIGHTS['dns'],
            'weight_jitter': SCORING_WEIGHTS['jitter'],
            'cap_value': CAP,
            'loss_sla_pct': LOSS_SLA_PCT,

            # Scores finales
            'score': round(metrics.max_score, 4),           # alias legacy de max_score
            'score_dns1': round(metrics.score_dns1, 4),
            'score_dns2': round(metrics.score_dns2, 4),
            'max_score': round(metrics.max_score, 4),

            # Umbrales de decisión vigentes
            'umbral_failover': UMBRAL_FAILOVER,
            'umbral_retorno': UMBRAL_RETORNO,

            # Estado del failover
            'current_provider': cycle_data['current_provider'],
            'provider_changed': cycle_data['provider_changed'],
            'provider_change_reason': cycle_data.get('change_reason', ''),
            'degradation_cycle': cycle_data['degradation_cycle_report'],
            'quality_status': self._determine_quality_status(metrics),
            'decision': cycle_data.get('decision', 'normal'),
            'immediate_failover_triggered': immediate_trigger,
        }
        return metric

    def send_metrics_to_timescaledb(
        self, cycle_data: Dict[str, Any], metrics: LatencyMetrics, immediate_trigger: bool,
        timestamp: Optional[datetime] = None
    ):
        if not self.ts_client:
            return
        try:
            timestamp = timestamp or datetime.now(timezone.utc)
            metric = self._build_metric_record(cycle_data, metrics, immediate_trigger, timestamp)

            self.ts_client.insert_bgp_metrics_new(metric)

            if cycle_data['provider_changed']:
                event = {
                    # ⚠️ v2.7 fix: reutilizar EXPLÍCITAMENTE el mismo timestamp
                    # de la métrica de este ciclo. Sin esto, el INSERT dinámico
                    # omite la columna 'time' y TimescaleDB usa su default
                    # (NOW() real del servidor) — en producción pasa
                    # desapercibido porque "ahora" y "el ciclo" son casi el
                    # mismo instante, pero en generación sintética (donde el
                    # reloj se congela por ciclo) desincroniza completamente
                    # los eventos del timeline simulado — todos quedan
                    # timestamped con el momento REAL de ejecución del script,
                    # no con el ciclo sintético que los originó. Esto rompía
                    # provider_changes_last_hour/time_since_last_change_min en
                    # feature_engine_incremental.py (siempre 0/NULL).
                    'time': timestamp,
                    'previous_provider': cycle_data['previous_provider'],
                    'new_provider': cycle_data['new_provider'],
                    'change_reason': cycle_data['change_reason'],
                    'previous_provider_score': 0.0,
                    'new_provider_score': round(metrics.max_score, 4),
                    'detection_cycles': cycle_data['cycle'],
                    'detected_by': 'bgp_failover_engine_v2'
                }
                result = self.ts_client.insert_failover_event(event)
                if result:
                    logging.info(f"✅ TimescaleDB: Failover registrado en ciclo #{cycle_data['cycle']}")

        except Exception as e:
            logging.error(f"❌ Error enviando a TimescaleDB: {e}")

    # ------------------------------------------------------------------
    # Exportación al dashboard (v2.2)
    # ------------------------------------------------------------------
    def _dashboard_targets_meta(self) -> List[Dict[str, Any]]:
        """Targets sondeados por ciclo. 'prefix' mapea a las claves <prefix>_latency_ms/_jitter_ms/_loss_pct."""
        peer_ip = self.provider_peer_ip_map.get('PROVIDER1') or PEER_IPS.get('PROVIDER1', '')
        jit = {'jitter_warn': JITTER_THRESHOLDS['warning'], 'jitter_crit': JITTER_THRESHOLDS['critical']}
        return [
            {'id': 'peer', 'name': 'Peer PROVIDER1', 'address': peer_ip, 'prefix': 'peer',
             'thresholds': {'latency_warn': PEER_THRESHOLDS['warning'],
                            'latency_crit': PEER_THRESHOLDS['critical'], **jit}},
            {'id': 'dns1', 'name': 'DNS1', 'address': DNS_DESTINATIONS['DNS1'], 'prefix': 'dns1',
             'thresholds': {'latency_warn': DNS_THRESHOLDS['DNS1']['warning'],
                            'latency_crit': DNS_THRESHOLDS['DNS1']['critical'], **jit}},
            {'id': 'dns2', 'name': 'DNS2', 'address': DNS_DESTINATIONS['DNS2'], 'prefix': 'dns2',
             'thresholds': {'latency_warn': DNS_THRESHOLDS['DNS2']['warning'],
                            'latency_crit': DNS_THRESHOLDS['DNS2']['critical'], **jit}},
        ]

    def export_to_dashboard(
        self, cycle_data: Dict[str, Any], metrics: LatencyMetrics, immediate_trigger: bool,
        timestamp: datetime
    ):
        """
        Genera el .json del ciclo (outbox) y lo encola para enviarlo a la API del dashboard.
        NUNCA debe afectar al ciclo de failover: cualquier error se loguea y se ignora.
        Es independiente de TimescaleDB (funciona aunque la DB esté caída).
        """
        if not self.dashboard_exporter:
            return
        try:
            metric = self._build_metric_record(cycle_data, metrics, immediate_trigger, timestamp)
            event = None
            if cycle_data['provider_changed']:
                event = {
                    'type': cycle_data.get('decision') or 'failover',   # failover | failover_inmediato | retorno
                    'from': cycle_data['previous_provider'],
                    'to': cycle_data['new_provider'],
                    'reason': cycle_data.get('change_reason', ''),
                }
                # En el dashboard, "proveedor activo" = el vigente DESPUÉS de este ciclo
                # (TimescaleDB conserva la semántica original: proveedor al inicio del ciclo).
                metric['current_provider'] = cycle_data['new_provider']
            elif cycle_data.get('dash_event'):
                event = cycle_data['dash_event']          # v2.9: cambio confirmado / alerta del actuador (solo dashboard)
            paths = build_paths(self.last_mtr_reports, ASN_STATIC_TABLE)
            payload = build_payload(metric, self.dashboard_targets, DASHBOARD_SOURCE, event, paths)
            self.dashboard_exporter.export(payload)
        except Exception as e:
            logging.error(f"❌ Error exportando al dashboard (se ignora, el ciclo continúa): {e}")

    def _determine_quality_status(self, metrics: LatencyMetrics) -> str:
        """
        Bucket de calidad ATADO a los mismos criterios que usa la decisión de
        failover (v2.2: incluye breach individual, no solo el score conjunto,
        para que 'excellent'/'warning' no oculten una métrica aislada crítica).

        v2.6: peer se incluye SIEMPRE acá (include_peer=True, default) — el
        nodo de monitoreo mide el peer de PROVIDER1 independientemente de la
        ruta activa, así que es una señal válida en cualquier estado. La única
        excepción es el bypass de seguridad (should_switch_provider), donde
        usar peer para decidir la DIRECCIÓN del switch mientras estamos en
        PROVIDER2 llevaría a saltar hacia el propio standby degradado.
        """
        if not metrics.is_healthy() or metrics.max_score > UMBRAL_FAILOVER or metrics.has_individual_critical_breach():
            return "critical"
        # v2.7: 'warning' también si ALGUNA métrica superó su propio umbral warning.
        # Solo es una etiqueta informativa: no interviene en la decisión de failover/retorno.
        if metrics.max_score >= UMBRAL_RETORNO or metrics.has_individual_warning():
            return "warning"
        return "excellent"

    # ------------------------------------------------------------------
    # Ciclo principal
    # ------------------------------------------------------------------
    def run_cycle(self):
        try:
            logging.info("=" * 80)
            if self.actuator is not None:
                self._actuator_begin_cycle()          # v2.9: resolver el actuador ANTES de medir y evaluar
            logging.info(f"🔍 Ciclo #{self.cycle_count} - Primary: {self.current_primary_provider}")

            (
                new_provider, reason, metrics, immediate_trigger,
                degradation_cycle_report, sustained_report
            ) = self.should_switch_provider()
            decided_change = new_provider != self.current_primary_provider
            # v2.9: con actuador, "decidir" ≠ "cambiar": el estado cambia solo cuando el actuador lo confirma
            provider_will_change = decided_change and self.actuator is None

            cycle_data = {
                "cycle": self.cycle_count,
                "current_provider": self.current_primary_provider,
                "provider_changed": provider_will_change,
                "previous_provider": self.current_primary_provider if provider_will_change else None,
                "new_provider": new_provider if provider_will_change else None,
                "change_reason": reason,
                "degradation_cycle_report": degradation_cycle_report,
                "sustained_report": sustained_report,
                "decision": self._determine_decision(
                    metrics, decided_change, immediate_trigger, degradation_cycle_report
                )
            }

            requested = False
            if metrics and self.actuator is not None:
                requested = self._actuator_decide(cycle_data, decided_change, new_provider, reason, metrics)
                if self._dash_events:                  # resultado del actuador: va al dashboard, NO a TimescaleDB
                    cycle_data['dash_event'] = self._dash_events.pop(0)

            if metrics:
                # v2.2: un único timestamp por ciclo, compartido por TimescaleDB y el dashboard
                cycle_ts = datetime.now(timezone.utc)
                self._persist_cycle(cycle_data, metrics, immediate_trigger, cycle_ts, request=requested)
                self.export_to_dashboard(cycle_data, metrics, immediate_trigger, cycle_ts)

            if provider_will_change:
                self.switch_to_provider(new_provider, reason)
                logging.info(f"🔄 Failover: {cycle_data['previous_provider']} → {new_provider} (ciclo: {self.cycle_count})")
            elif requested:
                logging.info(f"⏳ Cambio decidido en el ciclo #{self.cycle_count}: a la espera del actuador — {reason}")
            else:
                logging.info(f"✓ Sin cambios - {reason}")

            self.cycle_count += 1

        except Exception as e:
            logging.error(f"❌ Error en ciclo: {e}", exc_info=True)

    def _determine_decision(
        self,
        metrics: Optional[LatencyMetrics],
        provider_will_change: bool,
        immediate_trigger: bool,
        degradation_cycle_report: int,
    ) -> str:
        if not metrics:
            return "error"
        if immediate_trigger:
            return "failover_inmediato"
        if provider_will_change:
            if self.current_primary_provider == 'PROVIDER2' and metrics.max_score < UMBRAL_RETORNO:
                return "retorno"
            return "failover"
        if (metrics.max_score > UMBRAL_FAILOVER or metrics.has_individual_critical_breach()) and degradation_cycle_report > 0:
            return "degradacion"
        return "normal"


DEFAULT_LOG_FILE = '/var/log/bgp_failover.log'
ACTUATOR_MODES = ('off', 'plan-only', 'enforce')

HELP_EPILOG = """
detalle de los modos:
  --test         Entorno de pruebas (laboratorio Containerlab). Los ASN de los saltos se
                 toman de la tabla de ASN de documentación (IPv6 -> ASN) y mtr se ejecuta
                 SIN -z, porque esos ASN no existen en Internet y nadie puede resolverlos.
  --production   Entorno de producción (es el modo por defecto). NO usa la tabla de ASN de
                 documentación: mtr se ejecuta con -z y el ASN de cada salto lo resuelve
                 mtr por DNS (Team Cymru, origin6.asn.cymru.com); requiere salida DNS.
                 Un salto sin ASN resoluble se muestra como AS???.

  El modo también puede fijarse con la variable ENGINE_MODE=test|production
  (el flag --test / --production tiene prioridad).

ejemplos:
  python3 bgp_failover_engine.py --test                    # laboratorio
  python3 bgp_failover_engine.py --test --asn-table lab_asn.json
  python3 bgp_failover_engine.py --production              # (o sin flags)
  python3 bgp_failover_engine.py --production --asn-lookup off
  python3 bgp_failover_engine.py --test --show-config      # muestra la configuración y sale
  python3 bgp_failover_engine.py --test --actuator plan-only   # ensayo: el actuador calcula, no toca el router
  python3 bgp_failover_engine.py --test --actuator enforce     # el actuador cambia las políticas del NE40

tabla de ASN (--asn-table): archivo JSON {"2001:db8:1::2": 65002, "2001:db8:3::2": "AS65100"}.
  Agrega o reemplaza entradas de la tabla incorporada (solo en --test).

actuador de políticas BGP (--actuator):
  off         (default) no se invoca al actuador; el cambio de proveedor es solo interno, como en la v2.8.
  plan-only   invoca al actuador con --dry-run: registra qué cambiaría en el router SIN tocarlo; el estado
              interno cambia como en off (simulación), pero pasando por el mismo flujo asíncrono.
  enforce     el actuador aplica el cambio en el router. El proveedor interno cambia SOLO si responde
              applied o no_change; cooldown/busy se reintentan en el ciclo siguiente; rolled_back, failed o
              timeout generan una alerta (log + evento "actuador" en el dashboard) y no cambian el estado.
  Antes de arrancar se lee el estado real del router (actuador "status") y ese estado manda sobre la BD.
  TimescaleDB guarda lo mismo con y sin actuador (métricas crudas, degradación/mejora sostenida, failover y
  retorno); el resultado del actuador se ve solo en el log y en el dashboard (eventos).

variables de entorno (no se pasan por flag porque la línea de comandos es visible con `ps`):
  ACTUATOR_USER, ACTUATOR_PASSWORD   credenciales SSH del router (obligatorias con --actuator plan-only|enforce)
  ACTUATOR_CONFIG         ruta de actuator.toml (alternativa a --actuator-config)
  DASHBOARD_API_KEY       clave de la API del dashboard
  DASHBOARD_OUTBOX_DIR, DASHBOARD_CA_BUNDLE, ...   ver dashboard_exporter.py
"""


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog='bgp_failover_engine.py',
        description=f'BGP Failover Engine v{ENGINE_VERSION} — monitoreo de PROVIDER1 (peer + DNS1 + DNS2) '
                    'con failover/retorno automático y exportación al dashboard.',
        epilog=HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    mode = ap.add_argument_group('modo de ejecución')
    ex = mode.add_mutually_exclusive_group()
    ex.add_argument('--test', dest='mode', action='store_const', const='test',
                    help='entorno de pruebas: ASN desde la tabla de documentación, mtr sin -z')
    ex.add_argument('--production', dest='mode', action='store_const', const='production',
                    help='entorno de producción (por defecto): ASN resueltos por mtr -z, sin tabla de documentación')

    asn = ap.add_argument_group('resolución de ASN en el panel de ruta')
    asn.add_argument('--asn-table', metavar='ARCHIVO.json', default=None,
                     help='(solo --test) JSON {ip: asn} que agrega/reemplaza entradas de la tabla de documentación')
    asn.add_argument('--asn-lookup', choices=('auto', 'on', 'off'), default='auto',
                     help='ejecutar mtr con -z (resolución de ASN por DNS). auto = on en production, off en test '
                          '(default: %(default)s)')

    dash = ap.add_argument_group('dashboard')
    dash.add_argument('--no-dashboard', action='store_true', help='no exportar al dashboard (TimescaleDB sigue igual)')
    dash.add_argument('--dashboard-url', metavar='URL', default=None,
                      help='URL de /api/ingest.php (reemplaza DASHBOARD_URL; sin URL solo genera los .json del outbox)')
    dash.add_argument('--dashboard-source', metavar='NOMBRE', default=None,
                      help=f'nombre del origen que se muestra en el dashboard (reemplaza DASHBOARD_SOURCE; actual: {DASHBOARD_SOURCE})')

    act = ap.add_argument_group('actuador de políticas BGP (credenciales por entorno: ACTUATOR_USER / ACTUATOR_PASSWORD)')
    act.add_argument('--actuator', choices=ACTUATOR_MODES, default='off',
                     help='off = sin actuador (default) | plan-only = ensayo con --dry-run, no toca el router | '
                          'enforce = aplica los cambios en el router (default: %(default)s)')
    act.add_argument('--actuator-script', metavar='RUTA', default=None,
                     help='ruta de bgp_policy_actuator.py (default: junto a este script)')
    act.add_argument('--actuator-config', metavar='RUTA', default=None,
                     help='ruta de actuator.toml (default: ACTUATOR_CONFIG o junto a este script)')
    act.add_argument('--actuator-timeout', metavar='SEG', type=int, default=ACTUATOR_TIMEOUT_S,
                     help='tope por invocación al actuador; al vencer se lo termina y se alerta (default: %(default)s)')
    act.add_argument('--actuator-python', metavar='PYTHON', default=None,
                     help='intérprete con el que se ejecuta el actuador (necesita Python >= 3.11 y netmiko; '
                          'default: el mismo del motor)')

    misc = ap.add_argument_group('otros')
    misc.add_argument('--log-file', metavar='RUTA', default=DEFAULT_LOG_FILE,
                      help='archivo de log (default: %(default)s); si no se puede escribir, se usa solo la consola')
    misc.add_argument('--show-config', action='store_true',
                      help='mostrar la configuración efectiva (modo, ASN, dashboard) y salir sin medir nada')
    misc.add_argument('--version', action='version', version=f'%(prog)s {ENGINE_VERSION}')
    return ap


def resolve_cli_config(args: argparse.Namespace, ap: argparse.ArgumentParser) -> None:
    """Traduce los flags a la configuración global del motor (y valida combinaciones)."""
    global ENGINE_MODE, MTR_ASLOOKUP, ASN_STATIC_TABLE, DASHBOARD_EXPORT_ENABLED, DASHBOARD_SOURCE
    global ACTUATOR_MODE, ACTUATOR_SCRIPT, ACTUATOR_CONFIG, ACTUATOR_PYTHON, ACTUATOR_TIMEOUT_S

    # modo: flag > ENGINE_MODE > production
    mode = args.mode
    if mode is None:
        env_mode = os.getenv('ENGINE_MODE', '').strip().lower()
        if env_mode in ('test', 'testing', 'lab'):
            mode = 'test'
        elif env_mode in ('production', 'prod', ''):
            mode = 'production'
        else:
            ap.error(f"ENGINE_MODE={env_mode!r} no es válido (usar test o production)")
    ENGINE_MODE = mode

    # tabla de ASN: solo en test
    if mode == 'test':
        if not DASHBOARD_EXPORT_AVAILABLE:
            ASN_STATIC_TABLE = None
        else:
            table = normalize_asn_table(DOC_ASN_TABLE)
            if args.asn_table:
                try:
                    table.update(load_asn_table(args.asn_table))
                except (OSError, ValueError) as e:        # json.JSONDecodeError es ValueError
                    ap.error(f"--asn-table {args.asn_table}: {e}")
            ASN_STATIC_TABLE = table
    else:
        if args.asn_table:
            ap.error("--asn-table solo se puede usar con --test (en producción no se usa tabla estática de ASN)")
        ASN_STATIC_TABLE = None

    # mtr -z: flag > MTR_ASLOOKUP (compatibilidad v2.3) > default del modo
    if args.asn_lookup == 'on':
        MTR_ASLOOKUP = True
    elif args.asn_lookup == 'off':
        MTR_ASLOOKUP = False
    elif os.getenv('MTR_ASLOOKUP') is not None:
        MTR_ASLOOKUP = os.getenv('MTR_ASLOOKUP') == '1'
    else:
        MTR_ASLOOKUP = (mode == 'production')

    # actuador (v2.9)
    ACTUATOR_MODE = args.actuator
    if args.actuator_timeout < 20:
        ap.error("--actuator-timeout debe ser >= 20 s (un apply real tarda ~17 s)")
    ACTUATOR_TIMEOUT_S = args.actuator_timeout
    if args.actuator_script:
        ACTUATOR_SCRIPT = os.path.abspath(args.actuator_script)
    cfg = args.actuator_config or os.getenv('ACTUATOR_CONFIG')
    if cfg:
        ACTUATOR_CONFIG = os.path.abspath(cfg)
    if args.actuator_python:
        ACTUATOR_PYTHON = args.actuator_python

    # dashboard
    if args.no_dashboard:
        DASHBOARD_EXPORT_ENABLED = False
    if args.dashboard_url is not None:
        os.environ['DASHBOARD_URL'] = args.dashboard_url      # DashboardExporter.from_env() lo lee
    if args.dashboard_source is not None:
        DASHBOARD_SOURCE = args.dashboard_source
        os.environ['DASHBOARD_SOURCE'] = args.dashboard_source


def validate_actuator_setup() -> List[str]:
    """Problemas que impedirían usar el actuador (lista vacía = todo listo). Nunca imprime secretos."""
    if ACTUATOR_MODE == 'off':
        return []
    problems: List[str] = []
    if not os.path.isfile(ACTUATOR_SCRIPT):
        problems.append(f"no existe el script del actuador: {ACTUATOR_SCRIPT} (usar --actuator-script)")
    if not os.path.isfile(ACTUATOR_CONFIG):
        problems.append(f"no existe la configuración del actuador: {ACTUATOR_CONFIG} (usar --actuator-config)")
    for var in ('ACTUATOR_USER', 'ACTUATOR_PASSWORD'):
        if not os.getenv(var):
            problems.append(f"falta la variable de entorno {var} (credenciales del router; no se aceptan por flag)")
    try:
        r = subprocess.run([ACTUATOR_PYTHON, '-c', 'import sys, tomllib, netmiko; sys.exit(0)'],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            problems.append(f"el intérprete {ACTUATOR_PYTHON} no puede importar tomllib/netmiko "
                            f"(necesita Python >= 3.11 y 'pip install netmiko'; usar --actuator-python)")
    except (OSError, subprocess.TimeoutExpired) as e:
        problems.append(f"no se pudo ejecutar el intérprete {ACTUATOR_PYTHON}: {e}")
    return problems


def describe_config(log_file: str) -> str:
    lines = [f"BGP Failover Engine v{ENGINE_VERSION}",
             f"  Modo:             {ENGINE_MODE}"]
    if ASN_STATIC_TABLE is not None:
        lines.append(f"  Tabla de ASN:     documentación ({len(ASN_STATIC_TABLE)} entradas): "
                     + ", ".join(f"{ip}=AS{asn}" for ip, asn in ASN_STATIC_TABLE.items()))
    else:
        lines.append("  Tabla de ASN:     no se usa (el ASN lo informa mtr)")
    lines.append(f"  mtr -z (ASN DNS): {'sí' if MTR_ASLOOKUP else 'no'}")
    if DASHBOARD_EXPORT_ENABLED and DASHBOARD_EXPORT_AVAILABLE:
        key = 'definida' if os.getenv('DASHBOARD_API_KEY') else 'VACÍA'
        lines.append(f"  Dashboard:        activo | URL={os.getenv('DASHBOARD_URL') or '(solo archivos)'} "
                     f"| origen={DASHBOARD_SOURCE} | API key {key}")
    else:
        why = 'desactivado' if not DASHBOARD_EXPORT_ENABLED else 'módulo dashboard_exporter no disponible'
        lines.append(f"  Dashboard:        {why}")
    if ACTUATOR_MODE == 'off':
        lines.append("  Actuador BGP:     off (cambio de proveedor solo interno)")
    else:
        creds = 'definidas' if os.getenv('ACTUATOR_USER') and os.getenv('ACTUATOR_PASSWORD') else 'FALTAN'
        what = 'plan-only (--dry-run, NO toca el router)' if ACTUATOR_MODE == 'plan-only' else 'enforce (APLICA en el router)'
        lines.append(f"  Actuador BGP:     {what} | timeout {ACTUATOR_TIMEOUT_S}s | credenciales {creds}")
        lines.append(f"                    script={ACTUATOR_SCRIPT} | config={ACTUATOR_CONFIG}")
    lines.append(f"  Log:              {log_file}")
    lines.append(f"  Ciclo: {CYCLE_INTERVAL}s | Umbral failover {UMBRAL_FAILOVER} | retorno {UMBRAL_RETORNO}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None):
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    resolve_cli_config(args, ap)

    if args.show_config:
        print(describe_config(args.log_file))
        for pr in validate_actuator_setup():
            print(f"  ⚠️ actuador: {pr}")
        return 0

    problems = validate_actuator_setup()
    if problems:
        print(f"❌ No se puede iniciar con --actuator {ACTUATOR_MODE}:", file=sys.stderr)
        for pr in problems:
            print(f"   - {pr}", file=sys.stderr)
        return 2

    handlers: List[logging.Handler] = [logging.StreamHandler()]
    try:
        handlers.append(logging.FileHandler(args.log_file))
    except OSError as e:
        print(f"⚠️ No se puede escribir el log en {args.log_file} ({e}); se usa solo la consola.", file=sys.stderr)
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=handlers
    )

    try:
        subprocess.run(['mtr', '--version'], capture_output=True, check=True)
    except Exception:
        logging.error("❌ MTR no instalado. Instalar con: apt-get install mtr")
        return 1

    engine = BGPFailoverEngine()
    if engine.actuator is not None:
        engine.sync_from_router()

    logging.info(f"🚀 BGP Failover Engine v{ENGINE_VERSION} - Scoring normalizado (ratio-a-umbral)")
    for line in describe_config(args.log_file).splitlines()[1:]:
        logging.info(line.strip())
    if ENGINE_MODE == 'production' and not MTR_ASLOOKUP:
        logging.warning("⚠️ Modo production con mtr -z desactivado: los ASN del panel de ruta se mostrarán como AS???")
    logging.info(f"📍 Monitoreo: PROVIDER1 (peer + DNS1 + DNS2)")
    logging.info(f"⏱️ Ciclo: {CYCLE_INTERVAL}s")
    logging.info(f"🎯 Umbral Failover: {UMBRAL_FAILOVER} | Umbral Retorno: {UMBRAL_RETORNO}")
    logging.info(f"📏 Cap: {CAP} | Ventana pérdida: {LOSS_WINDOW_CYCLES} ciclos | SLA: {LOSS_SLA_PCT}%")
    logging.info("=" * 80)

    def _on_sigterm(signum, frame):            # systemd/docker stop: salir igual que con Ctrl+C (vuelca lo retenido)
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        while True:
            engine.run_cycle()
            time.sleep(CYCLE_INTERVAL)
    except KeyboardInterrupt:
        logging.info("🛑 Interrumpido por el usuario")
        engine.shutdown()
        return 0


if __name__ == "__main__":
    exit(main())
