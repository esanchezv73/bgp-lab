#!/usr/bin/env python3
"""
bgp_policy_actuator.py — Actuador de políticas BGP para el router de core (Huawei NE40, VRP) — v0.2

Programa INDEPENDIENTE del motor de captura: el motor lo invoca (línea de comandos) y recibe un
resultado en JSON. No depende de NetBox, Git ni CI.

Qué hace
  Lleva el router a uno de dos estados deseados, definidos en el archivo de configuración con las
  mismas políticas (route-policy) que se aplican a mano:
      provider1  -> PROVIDER1 primario (retorno)
      provider2  -> PROVIDER2 primario (failover)
  Cada estado fija valores ABSOLUTOS, así que aplicar dos veces el mismo estado no cambia nada.

Comandos
  check    Solo lectura. Conecta, lee las políticas y los peers y muestra qué estado detecta.
  status   Solo lectura. Estado detectado del router (provider1 / provider2 / unknown).
  plan     Solo lectura. Qué cambiaría para llegar a --state (sin tocar el router).
  apply    Cambia el router a --state (si behavior.mode = "enforce"; si no, equivale a plan).
  history  Últimos intentos registrados.
  disable / enable   Interruptor de apagado: rechaza todo `apply` mientras esté activo.

Códigos de salida
  0 correcto (applied / no_change / planned)      1 error de uso o de configuración
  2 rechazado por guardarraíl o precheck          3 falló y se revirtió (estado anterior verificado)
  4 falló y el estado del router es INCIERTO      5 ocupado (otra ejecución en curso)

Credenciales: variables de entorno ACTUATOR_USER y ACTUATOR_PASSWORD (nunca por argumentos).

Aviso: la capa de sesión con el NE40 (clase NetmikoSession: commit trial, abort, prompts) se probó
contra un simulador, NO contra un NE40 real. Ver LEEME-ACTUADOR.md para el orden de validación.
"""
from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import logging
import os
import re
import sys
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Protocol, Set, Tuple

VERSION = "0.2"

EXIT_OK, EXIT_CONFIG, EXIT_REJECTED, EXIT_ROLLED_BACK, EXIT_FAILED, EXIT_BUSY = 0, 1, 2, 3, 4, 5
STATUS_EXIT = {"planned": EXIT_OK, "no_change": EXIT_OK, "applied": EXIT_OK, "rejected": EXIT_REJECTED,
               "rolled_back": EXIT_ROLLED_BACK, "failed": EXIT_FAILED, "busy": EXIT_BUSY}

log = logging.getLogger("actuator")

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
EVENT_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
NODE_HDR_RE = re.compile(r"^\s*(?:permit|deny)\s*:\s*(\d+)", re.I)
DEVICE_ERR_RE = re.compile(r"(Error:|Unrecognized command|Incomplete command|Too many parameters|Wrong parameter)", re.I)


class ConfigError(Exception):
    """Configuración inválida o incompleta."""


class ParseError(Exception):
    """No se pudo interpretar la salida del router."""


class DeviceError(Exception):
    """El router rechazó un comando o respondió algo inesperado."""


class VerifyError(Exception):
    """El estado del router tras el cambio no es el esperado."""


def norm(line: str) -> str:
    return " ".join(line.split()).lower()


# ----------------------------------------------------------------------------------------------
# Configuración
# ----------------------------------------------------------------------------------------------
@dataclass
class StateDef:
    name: str
    description: str
    lines: List[str]                                           # se envían tal cual al router
    expected: Dict[Tuple[str, str], Set[str]] = field(default_factory=dict)   # (política, nodo) -> líneas apply
    kinds: Dict[Tuple[str, str], Set[str]] = field(default_factory=dict)      # (política, nodo) -> tipos que fija
    require_peers: List[str] = field(default_factory=list)

    @property
    def policies(self) -> Set[str]:
        return {p for p, _ in self.expected}


@dataclass
class PeerDef:
    name: str
    ip: str
    show: str


@dataclass
class Config:
    host: str
    port: int
    device_type: str
    timeout: int
    mode: str                  # plan-only | enforce
    commit_mode: str           # trial | plain
    trial_seconds: int
    save_after_apply: bool
    state_dir: Path
    cooldown_seconds: int
    max_attempts_per_hour: int
    allow_from_unknown: bool
    show_policy: str
    peers: Dict[str, PeerDef]
    states: Dict[str, StateDef]
    session_log: Optional[str] = None

    @property
    def all_policies(self) -> List[str]:
        names: Set[str] = set()
        for s in self.states.values():
            names |= s.policies
        return sorted(names)


def parse_state_lines(name: str, text: str) -> Tuple[List[str], Dict, Dict]:
    """
    Gramática permitida (lista blanca): bloques `route-policy N permit|deny node X` con líneas
    `apply ...` / `undo apply ...` y `quit`. Cualquier otra línea es un error: el archivo de
    configuración no puede inyectar comandos arbitrarios en el router.
    """
    lines: List[str] = []
    expected: Dict[Tuple[str, str], Set[str]] = {}
    kinds: Dict[Tuple[str, str], Set[str]] = {}
    cur: Optional[Tuple[str, str]] = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        n = norm(line)
        m = re.match(r"^route-policy (\S+) (permit|deny) node (\d+)$", n)
        if m:
            pname = line.split()[1]
            if not NAME_RE.match(pname):
                raise ConfigError(f"[{name}] nombre de route-policy inválido: {pname!r}")
            cur = (pname, m.group(3))
            expected.setdefault(cur, set())
            kinds.setdefault(cur, set())
        elif n == "quit":
            cur = None
        elif n.startswith("apply ") and cur:
            parts = n.split()
            if len(parts) < 3:
                raise ConfigError(f"[{name}] línea 'apply' incompleta: {line!r}")
            expected[cur].add(n)
            kinds[cur].add(parts[1])
        elif n.startswith("undo apply ") and cur:
            parts = n.split()
            kinds[cur].add(parts[2])
        else:
            raise ConfigError(f"[{name}] línea no permitida en el estado: {line!r} "
                              "(solo route-policy ... node, apply, undo apply y quit)")
        lines.append(line)
    if not expected:
        raise ConfigError(f"[{name}] el estado no define ninguna route-policy")
    if cur is not None:
        lines.append("quit")                      # cierra el último bloque si faltaba
    return lines, expected, kinds


def load_config(path: Path, state_dir_override: Optional[str] = None) -> Config:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"no existe el archivo de configuración: {path}")
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"TOML inválido en {path}: {e}")

    dev, beh, cmds = raw.get("device", {}), raw.get("behavior", {}), raw.get("commands", {})
    if not dev.get("host"):
        raise ConfigError("falta device.host")
    mode = beh.get("mode", "plan-only")
    if mode not in ("plan-only", "enforce"):
        raise ConfigError("behavior.mode debe ser 'plan-only' o 'enforce'")
    commit_mode = beh.get("commit_mode", "trial")
    if commit_mode not in ("trial", "plain"):
        raise ConfigError("behavior.commit_mode debe ser 'trial' o 'plain'")
    trial_seconds = int(beh.get("trial_seconds", 120))
    if commit_mode == "trial" and not (60 <= trial_seconds <= 65535):
        raise ConfigError("behavior.trial_seconds debe estar entre 60 y 65535")

    show_policy = cmds.get("show_policy", "display route-policy {name}")
    if "{name}" not in show_policy or not show_policy.lower().startswith("display "):
        raise ConfigError("commands.show_policy debe empezar con 'display ' y contener {name}")

    peers: Dict[str, PeerDef] = {}
    for p in raw.get("peers", []):
        try:
            ipaddress.ip_address(p["ip"])
        except (KeyError, ValueError):
            raise ConfigError(f"peer inválido: {p!r}")
        show = p.get("show", "display bgp peer")
        if not show.lower().startswith("display "):
            raise ConfigError(f"peers.show debe empezar con 'display ': {show!r}")
        peers[p["name"]] = PeerDef(p["name"], p["ip"], show)

    states: Dict[str, StateDef] = {}
    for sname, s in raw.get("states", {}).items():
        if not NAME_RE.match(sname):
            raise ConfigError(f"nombre de estado inválido: {sname!r}")
        lines, expected, kinds = parse_state_lines(sname, s.get("config", ""))
        req = list(s.get("require_peers", []))
        for r in req:
            if r not in peers:
                raise ConfigError(f"[{sname}] require_peers menciona un peer no definido: {r!r}")
        states[sname] = StateDef(sname, s.get("description", ""), lines, expected, kinds, req)
    if len(states) < 2:
        raise ConfigError("hay que definir al menos dos estados en [states.*]")

    sd = state_dir_override or beh.get("state_dir", "/var/lib/bgp_actuator")
    return Config(
        host=str(dev["host"]), port=int(dev.get("port", 22)), device_type=dev.get("device_type", "huawei_vrpv8"),
        timeout=int(dev.get("timeout", 30)), mode=mode, commit_mode=commit_mode, trial_seconds=trial_seconds,
        save_after_apply=bool(beh.get("save_after_apply", False)), state_dir=Path(sd),
        cooldown_seconds=int(beh.get("cooldown_seconds", 300)),
        max_attempts_per_hour=int(beh.get("max_attempts_per_hour", 4)),
        allow_from_unknown=bool(beh.get("allow_from_unknown", False)),
        show_policy=show_policy, peers=peers, states=states, session_log=dev.get("session_log"))


# ----------------------------------------------------------------------------------------------
# Sesión con el router
# ----------------------------------------------------------------------------------------------
class Session(Protocol):
    def open(self) -> None: ...
    def close(self) -> None: ...
    def show(self, cmd: str) -> str: ...
    def stage(self, lines: List[str]) -> None: ...          # entra a system-view y escribe las líneas, sin confirmar
    def commit_trial(self, seconds: int) -> None: ...       # activa la configuración en modo de prueba
    def commit(self) -> None: ...                           # confirma (la prueba o el candidato)
    def abort(self, trial_active: bool) -> None: ...        # revierte la prueba o descarta el candidato
    def save(self) -> None: ...


def _check_device_output(out: str, what: str) -> None:
    m = DEVICE_ERR_RE.search(out or "")
    if m:
        raise DeviceError(f"{what}: el router respondió {m.group(1)!r}: {out.strip()[:300]}")


class NetmikoSession:
    """
    Sesión SSH sobre Netmiko (driver huawei_vrpv8). Probada contra un SSH simulado; en el NE40 real ya
    funcionan la conexión, la lectura (display) y la carga de la configuración.

    v0.2: `commit` y `abort` se envían como comandos explícitos y contestan `[Y/N]` si el router lo pide, en
    lugar de usar Netmiko.commit(), que sale de system-view esperando el eco de `return` y se desincroniza si
    el equipo responde distinto. Todo el diálogo queda en `self.trace` (se incluye en el resultado si falla).
    """

    def __init__(self, cfg: Config, user: str, password: str):
        self.cfg, self.user, self.password = cfg, user, password
        self.conn = None
        self.trace: List[Dict[str, str]] = []

    def _note(self, cmd: str, out: str) -> None:
        self.trace.append({"cmd": cmd, "out": (out or "").strip()[-600:]})

    def _cmd(self, cmd: str, last_read: float = 3.0) -> str:
        """Comando sin esperar un prompt concreto (por tiempo de silencio); registra el diálogo."""
        out = self.conn.send_command_timing(cmd, last_read=last_read, read_timeout=self.cfg.timeout)
        self._note(cmd, out)
        return out

    def _answer_yes(self, out: str, what: str) -> str:
        last = out
        for _ in range(2):                              # como mucho dos confirmaciones encadenadas
            if "[y/n]" not in last.lower():             # solo se mira la última respuesta del router
                break
            last = self._cmd("y")
            out += "\n" + last
        _check_device_output(last, what)                # un 'Error:' viejo o un [Y/N] ya contestado no cuentan
        return out

    def open(self) -> None:
        from netmiko import ConnectHandler          # import perezoso: las pruebas no lo necesitan
        extra = {"session_log": self.cfg.session_log} if self.cfg.session_log else {}
        self.conn = ConnectHandler(
            device_type=self.cfg.device_type, host=self.cfg.host, port=self.cfg.port,
            username=self.user, password=self.password, conn_timeout=self.cfg.timeout,
            auth_timeout=self.cfg.timeout, banner_timeout=self.cfg.timeout, **extra)

    def close(self) -> None:
        if self.conn:
            try:
                self.conn.disconnect()
            finally:
                self.conn = None

    def show(self, cmd: str) -> str:
        return self.conn.send_command(cmd, read_timeout=self.cfg.timeout)

    def stage(self, lines: List[str]) -> None:
        out = self.conn.send_config_set(lines, exit_config_mode=False, read_timeout=self.cfg.timeout)
        self._note(f"(carga de {len(lines)} líneas)", out)
        _check_device_output(out, "carga de la configuración")

    def commit_trial(self, seconds: int) -> None:
        out = self._cmd(f"commit trial {seconds}")
        out = self._answer_yes(out, "commit trial")
        if "trial" not in out.lower():
            raise DeviceError(f"commit trial no confirmó el modo de prueba: {out.strip()[:300]}")

    def commit(self) -> None:
        out = self._cmd("commit")
        self._answer_yes(out, "commit")

    def abort(self, trial_active: bool) -> None:
        cmd = "abort trial" if trial_active else "clear configuration candidate"
        out = self._cmd(cmd)
        self._answer_yes(out, cmd)

    def save(self) -> None:
        out = self._cmd("return")                      # `save` se ejecuta desde la vista de usuario
        if "uncommitted" in out.lower():
            raise DeviceError(f"hay configuración sin confirmar: {out.strip()[:300]}")
        self.conn.save_config()


# ----------------------------------------------------------------------------------------------
# Lectura e interpretación del estado
# ----------------------------------------------------------------------------------------------
Snapshot = Dict[str, Dict[str, Set[str]]]       # política -> nodo -> líneas apply (normalizadas)


def parse_policy_output(text: str) -> Dict[str, Set[str]]:
    """
    Tolerante al formato exacto: un encabezado 'permit : 10' (o 'deny : N') abre un nodo y toda línea
    que empiece con 'apply ' pertenece al último nodo abierto. Si no hay ningún encabezado y la
    política no existe, devuelve vacío; si no hay encabezados y tampoco un aviso de inexistente, es
    un error de interpretación (mejor fallar que adivinar).
    """
    nodes: Dict[str, Set[str]] = {}
    cur: Optional[str] = None
    for raw in (text or "").splitlines():
        m = NODE_HDR_RE.match(raw)
        if m:
            cur = m.group(1)
            nodes.setdefault(cur, set())
            continue
        line = raw.strip()
        n = norm(line)
        if cur is not None and n.startswith("apply ") and not n.startswith("apply clauses"):
            nodes[cur].add(n)
    if not nodes:
        low = (text or "").lower()
        if "not exist" in low or "does not exist" in low or "no route-policy" in low:
            return {}
        raise ParseError("no pude interpretar la salida de la consulta de route-policy "
                         "(sin encabezado 'permit : N'); ajustar commands.show_policy")
    return nodes


def read_snapshot(session: Session, cfg: Config) -> Snapshot:
    snap: Snapshot = {}
    for pol in cfg.all_policies:
        snap[pol] = parse_policy_output(session.show(cfg.show_policy.format(name=pol)))
    return snap


def state_matches(state: StateDef, snap: Snapshot) -> bool:
    for key, exp in state.expected.items():
        pol, node = key
        dev_lines = snap.get(pol, {}).get(node)
        if dev_lines is None:
            return False
        kinds = state.kinds[key]
        actual = {l for l in dev_lines if len(l.split()) > 1 and l.split()[1] in kinds}
        if actual != exp:
            return False
    return True


def detect_state(cfg: Config, snap: Snapshot) -> Optional[str]:
    hits = [n for n, s in cfg.states.items() if state_matches(s, snap)]
    return hits[0] if len(hits) == 1 else None


def diff_to_state(state: StateDef, snap: Snapshot) -> List[str]:
    out = []
    for key, exp in sorted(state.expected.items()):
        pol, node = key
        dev_lines = snap.get(pol, {}).get(node, set())
        actual = {l for l in dev_lines if len(l.split()) > 1 and l.split()[1] in state.kinds[key]}
        if actual != exp:
            out.append(f"{pol} (nodo {node}): {sorted(actual) or '(ninguno)'} -> {sorted(exp) or '(ninguno)'}")
    return out


def peer_established(text: str, ip: str) -> Optional[bool]:
    """True/False según el estado del peer; None si la IP no aparece en la salida.
    Mira la línea de la IP y la siguiente (VRP parte las direcciones IPv6 largas en dos líneas)."""
    target = ipaddress.ip_address(ip)
    lines = (text or "").splitlines()
    for i, line in enumerate(lines):
        for tok in line.replace(",", " ").split():
            try:
                if ipaddress.ip_address(tok) == target:
                    window = " ".join(lines[i:i + 2]).lower()
                    return "established" in window
            except ValueError:
                continue
    return None


def check_peers(session: Session, cfg: Config, names: List[str]) -> List[str]:
    """Devuelve la lista de problemas (vacía = todo bien)."""
    problems = []
    for n in names:
        p = cfg.peers[n]
        res = peer_established(session.show(p.show), p.ip)
        if res is None:
            problems.append(f"peer {n} ({p.ip}) no aparece en la salida de '{p.show}'")
        elif not res:
            problems.append(f"peer {n} ({p.ip}) no está Established")
    return problems


# ----------------------------------------------------------------------------------------------
# Estado local: historial, bloqueo, interruptor
# ----------------------------------------------------------------------------------------------
class Store:
    def __init__(self, state_dir: Path, clock: Callable[[], float] = time.time):
        self.dir, self.clock = state_dir, clock
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            raise ConfigError(f"no puedo usar el directorio de estado {self.dir}: {e}")
        self.hist = self.dir / "history.jsonl"
        self.kill = self.dir / "DISABLED"
        self._lock_fd = None

    def lock(self) -> bool:
        self._lock_fd = open(self.dir / "lock", "w")
        try:
            fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            self._lock_fd.close()
            self._lock_fd = None
            return False

    def unlock(self) -> None:
        if self._lock_fd:
            fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            self._lock_fd.close()
            self._lock_fd = None

    def records(self) -> List[Dict[str, Any]]:
        out = []
        if self.hist.exists():
            for line in self.hist.read_text(encoding="utf-8").splitlines():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue                      # línea truncada por un corte: se ignora
        return out

    def append(self, rec: Dict[str, Any]) -> None:
        with open(self.hist, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def killed(self) -> Optional[str]:
        if os.getenv("ACTUATOR_DISABLED", "").lower() in ("1", "true", "yes"):
            return "variable ACTUATOR_DISABLED"
        if self.kill.exists():
            return self.kill.read_text(encoding="utf-8").strip() or "archivo DISABLED"
        return None


# ----------------------------------------------------------------------------------------------
# Orquestación
# ----------------------------------------------------------------------------------------------
class Actuator:
    def __init__(self, cfg: Config, session_factory: Callable[[], Session], store: Store,
                 clock: Callable[[], float] = time.time, include_trace: bool = False):
        self.cfg, self.session_factory, self.store, self.clock = cfg, session_factory, store, clock
        self.include_trace = include_trace

    # --- solo lectura -------------------------------------------------------------------------
    def _read(self) -> Tuple[Session, Snapshot, Optional[str]]:
        s = self.session_factory()
        s.open()
        try:
            snap = read_snapshot(s, self.cfg)
        except Exception:
            s.close()
            raise
        return s, snap, detect_state(self.cfg, snap)

    def status(self) -> Dict[str, Any]:
        s, snap, cur = self._read()
        s.close()
        return {"status": "ok", "state": cur or "unknown", "detail": {p: {n: sorted(v) for n, v in d.items()}
                                                                    for p, d in snap.items()}}

    def check(self) -> Dict[str, Any]:
        s, snap, cur = self._read()
        try:
            peers = {n: peer_established(s.show(p.show), p.ip) for n, p in self.cfg.peers.items()}
        finally:
            s.close()
        return {"status": "ok", "state": cur or "unknown", "peers_established": peers,
                "mode": self.cfg.mode, "commit_mode": self.cfg.commit_mode,
                "kill_switch": self.store.killed()}

    # --- apply / plan -------------------------------------------------------------------------
    def apply(self, target: str, event_id: Optional[str] = None, reason: str = "",
              dry_run: bool = False, force: bool = False) -> Dict[str, Any]:
        t0 = self.clock()
        res: Dict[str, Any] = {"target": target, "event_id": event_id, "reason": reason, "forced": force,
                               "ts": t0, "mode": "plan-only" if (dry_run or self.cfg.mode != "enforce") else "enforce",
                               "commit_mode": self.cfg.commit_mode}
        if target not in self.cfg.states:
            return {**res, "status": "rejected", "reason_code": "estado_desconocido",
                    "detail": f"estados válidos: {sorted(self.cfg.states)}"}
        if event_id and not EVENT_RE.match(event_id):
            return {**res, "status": "rejected", "reason_code": "event_id_invalido"}
        if not self.store.lock():
            return {**res, "status": "busy", "reason_code": "otra_ejecucion_en_curso"}
        try:
            return self._apply_locked(res, target, dry_run, force, t0)
        finally:
            self.store.unlock()

    def _record(self, res: Dict[str, Any], t0: float) -> Dict[str, Any]:
        res["duration_s"] = round(self.clock() - t0, 3)
        if res["status"] in ("applied", "no_change", "rolled_back", "failed"):
            self.store.append({k: res.get(k) for k in ("ts", "event_id", "target", "from", "status", "reason",
                                                       "reason_code", "detail", "duration_s", "forced", "commit_mode")}
                              | {"touched": res["status"] in ("applied", "rolled_back", "failed")})
        return res

    def _apply_locked(self, res, target, dry_run, force, t0):
        st = self.cfg.states[target]
        recs = self.store.records()

        # 1) idempotencia por event_id
        if res["event_id"]:
            for r in reversed(recs):
                if r.get("event_id") == res["event_id"] and r.get("status") in ("applied", "no_change"):
                    return {**res, "status": r["status"], "duplicate": True, "from": r.get("from"),
                            "detail": "evento ya procesado; no se tocó el router"}

        # 2) interruptor de apagado
        k = self.store.killed()
        if k and not dry_run:
            return {**res, "status": "rejected", "reason_code": "interruptor_activo", "detail": k}

        # 3) leer el estado actual (solo lectura)
        try:
            sess, snap, cur = self._read()
        except ParseError as e:
            return {**res, "status": "rejected", "reason_code": "no_pude_leer_estado", "detail": str(e)}
        except Exception as e:
            return {**res, "status": "rejected", "reason_code": "sin_acceso_al_router", "detail": str(e)}

        try:
            res["from"] = cur or "unknown"
            if cur == target:
                return self._record({**res, "status": "no_change", "detail": "el router ya está en ese estado"}, t0)

            res["changes"] = diff_to_state(st, snap)
            res["commands"] = st.lines

            # 4) guardarraíles
            if cur is None and not (force or self.cfg.allow_from_unknown):
                return {**res, "status": "rejected", "reason_code": "estado_actual_desconocido",
                        "detail": "el router no coincide con ningún estado definido; revisar a mano o usar --force"}
            if not force:
                touched = [r for r in recs if r.get("touched")]
                if touched and self.cfg.cooldown_seconds > 0:
                    wait = touched[-1]["ts"] + self.cfg.cooldown_seconds - self.clock()
                    if wait > 0:
                        return {**res, "status": "rejected", "reason_code": "cooldown",
                                "detail": f"faltan {int(wait)} s para el próximo cambio permitido"}
                recent = [r for r in touched if r["ts"] > self.clock() - 3600]
                if len(recent) >= self.cfg.max_attempts_per_hour:
                    return {**res, "status": "rejected", "reason_code": "limite_por_hora",
                            "detail": f"{len(recent)} intentos en la última hora (máximo {self.cfg.max_attempts_per_hour})"}

            # 5) precheck de peers del estado destino
            problems = check_peers(sess, self.cfg, st.require_peers) if st.require_peers else []
            if problems:
                return {**res, "status": "rejected", "reason_code": "precheck_peer", "detail": "; ".join(problems)}

            # 6) solo planificar
            if dry_run or self.cfg.mode != "enforce":
                return {**res, "status": "planned", "detail": "no se aplicó (modo plan-only o --dry-run)"}

            # 7) aplicar
            return self._do_apply(sess, snap, cur, st, res, t0)
        finally:
            sess.close()

    def _do_apply(self, sess: Session, pre: Snapshot, cur: Optional[str], st: StateDef, res, t0):
        cfg = self.cfg
        trial_active = False
        staged = False
        try:
            staged = True                        # aunque stage() falle a medias, puede quedar un candidato pendiente
            sess.stage(st.lines)
            if cfg.commit_mode == "trial":
                sess.commit_trial(cfg.trial_seconds)
                trial_active = True
            else:
                sess.commit()
                staged = False
            self._verify(sess, st)                          # estado + peers con la configuración ya activa
            if trial_active:
                sess.commit()                               # confirma: sin esto el router revierte solo
                trial_active = False
                staged = False
                self._verify(sess, st)                      # y verifica de nuevo ya confirmado
            if cfg.save_after_apply:
                sess.save()
            ok = {**res, "status": "applied", "detail": "cambio aplicado y verificado"}
            if self.include_trace and getattr(sess, "trace", None):
                ok["device_trace"] = sess.trace[-60:]
            return self._record(ok, t0)
        except Exception as e:
            log.error("fallo durante el cambio: %s", e)
            failed = self._rollback(sess, pre, cur, trial_active, staged, e, res)
            if getattr(sess, "trace", None):                  # diálogo real con el router, para diagnosticar
                failed["device_trace"] = sess.trace[-60:]
            return self._record(failed, t0)

    def _rollback(self, sess, pre: Snapshot, cur: Optional[str], trial_active: bool, staged: bool, err, res):
        cfg = self.cfg
        out = {**res, "error": str(err)}
        try:
            if staged or trial_active:
                sess.abort(trial_active)           # cambio pendiente o en prueba: se descarta
            else:
                # cambio ya confirmado (modo plain, o falló la verificación posterior a la confirmación):
                # se vuelve a aplicar el estado anterior
                if cur is None:
                    return {**out, "status": "failed", "reason_code": "sin_rollback_posible",
                            "detail": "estado anterior desconocido: sin forma segura de revertir; INTERVENIR"}
                sess.stage(cfg.states[cur].lines)
                sess.commit()
            after = read_snapshot(sess, cfg)
            if after == pre:
                return {**out, "status": "rolled_back", "reason_code": "verificacion_fallida",
                        "detail": "se revirtió y el estado anterior quedó verificado"}
            return {**out, "status": "failed", "reason_code": "rollback_no_verificado",
                    "detail": "se intentó revertir pero el estado leído no coincide con el anterior; INTERVENIR"}
        except Exception as e2:
            return {**out, "status": "failed", "reason_code": "rollback_fallido",
                    "detail": f"no se pudo revertir ({e2}); si hay prueba activa el router revierte solo a los "
                              f"{cfg.trial_seconds} s; INTERVENIR"}

    def _verify(self, sess: Session, st: StateDef) -> None:
        snap = read_snapshot(sess, self.cfg)
        got = detect_state(self.cfg, snap)
        if got != st.name:
            raise VerifyError(f"tras el cambio el router quedó en '{got or 'unknown'}', se esperaba '{st.name}': "
                              f"{diff_to_state(st, snap)}")
        problems = check_peers(sess, self.cfg, st.require_peers)
        if problems:
            raise VerifyError("; ".join(problems))


# ----------------------------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="bgp_policy_actuator.py", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="Salida: un objeto JSON por stdout; mensajes de log por stderr.\n"
                                        "Credenciales: ACTUATOR_USER / ACTUATOR_PASSWORD.")
    ap.add_argument("--config", default=os.getenv("ACTUATOR_CONFIG", "actuator.toml"), metavar="ARCHIVO.toml",
                    help="configuración (default: $ACTUATOR_CONFIG o ./actuator.toml)")
    ap.add_argument("--state-dir", default=None, help="reemplaza behavior.state_dir")
    ap.add_argument("--session-log", default=None, metavar="ARCHIVO",
                    help="guarda la sesión SSH completa (lo que devuelve el router) para diagnóstico")
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", help="solo lectura: conecta, lee políticas y peers")
    sub.add_parser("status", help="solo lectura: estado detectado")
    for name, h in (("plan", "solo lectura: qué cambiaría"), ("apply", "llevar el router al estado indicado")):
        p = sub.add_parser(name, help=h)
        p.add_argument("--state", required=True, help="estado destino (p. ej. provider1 | provider2)")
        if name == "apply":
            p.add_argument("--event-id", default=None, help="id del evento (idempotencia); lo envía el motor")
            p.add_argument("--reason", default="", help="motivo (queda en el historial)")
            p.add_argument("--dry-run", action="store_true", help="no aplicar aunque behavior.mode sea enforce")
            p.add_argument("--trace", action="store_true",
                           help="incluir en el resultado el diálogo con el router (siempre se incluye si falla)")
            p.add_argument("--force", action="store_true",
                           help="saltar cooldown, límite por hora y estado desconocido (uso de un operador, no del motor)")
    h = sub.add_parser("history", help="últimos intentos")
    h.add_argument("--last", type=int, default=10)
    d = sub.add_parser("disable", help="activar el interruptor de apagado")
    d.add_argument("--reason", default="desactivado manualmente")
    sub.add_parser("enable", help="desactivar el interruptor de apagado")
    return ap


def emit(obj: Dict[str, Any]) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def main(argv: Optional[List[str]] = None, session_factory: Optional[Callable[[Config], Session]] = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(levelname)s %(message)s")
    try:
        cfg = load_config(Path(args.config), args.state_dir)
        if args.session_log:
            cfg.session_log = args.session_log
        store = Store(cfg.state_dir)

        if args.cmd == "history":
            emit({"history": store.records()[-max(1, args.last):]})
            return EXIT_OK
        if args.cmd == "disable":
            store.kill.write_text(args.reason[:200] + "\n", encoding="utf-8")
            emit({"status": "ok", "kill_switch": "activo"})
            return EXIT_OK
        if args.cmd == "enable":
            store.kill.unlink(missing_ok=True)
            emit({"status": "ok", "kill_switch": "inactivo"})
            return EXIT_OK

        if session_factory is None:
            user, pwd = os.getenv("ACTUATOR_USER"), os.getenv("ACTUATOR_PASSWORD")
            if not user or not pwd:
                raise ConfigError("faltan las variables de entorno ACTUATOR_USER y ACTUATOR_PASSWORD")
            factory = lambda: NetmikoSession(cfg, user, pwd)            # noqa: E731
        else:
            factory = lambda: session_factory(cfg)                      # noqa: E731
        act = Actuator(cfg, factory, store, include_trace=bool(getattr(args, "trace", False)))

        if args.cmd == "check":
            emit(act.check())
            return EXIT_OK
        if args.cmd == "status":
            emit(act.status())
            return EXIT_OK
        if args.cmd == "plan":
            res = act.apply(args.state, dry_run=True)
        else:
            res = act.apply(args.state, event_id=args.event_id, reason=args.reason,
                            dry_run=args.dry_run, force=args.force)
        emit(res)
        return STATUS_EXIT.get(res["status"], EXIT_FAILED)
    except ConfigError as e:
        emit({"status": "config_error", "detail": str(e)})
        return EXIT_CONFIG
    except ParseError as e:
        emit({"status": "rejected", "reason_code": "no_pude_leer_estado", "detail": str(e)})
        return EXIT_REJECTED
    except Exception as e:                                              # fallo de conexión u otro
        emit({"status": "rejected", "reason_code": "sin_acceso_al_router", "detail": f"{type(e).__name__}: {e}"})
        return EXIT_REJECTED


if __name__ == "__main__":
    sys.exit(main())
