#!/usr/bin/env python3
"""agentleak: revisa si tus secretos están expuestos a los agentes de IA de código.

Busca llaves pegadas en archivos de instrucciones (CLAUDE.md, AGENTS.md, .cursor/rules...)
y en configuraciones MCP, y revisa que cada agente tenga bloqueada la lectura de tus .env.
Sin dependencias: solo Python 3.8+.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, asdict
from pathlib import Path

__version__ = "1.0.0"

# Archivos que los agentes leen al iniciar cada sesión
INSTRUCCIONES = [
    "CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", "AGENTS.md", "AGENT.md", "GEMINI.md",
    ".github/copilot-instructions.md", ".cursorrules", ".windsurfrules", ".clinerules",
    ".cursor/rules/*", ".github/instructions/*", ".windsurf/rules/*", ".clinerules/*",
]
# Configuraciones de servidores MCP, donde suelen quedar llaves de API
MCP = [
    ".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json",
    ".windsurf/mcp.json", "mcp.json", "claude_desktop_config.json", ".claude/settings.json",
    ".claude/settings.local.json",
]
# Cómo bloquea cada agente la lectura de archivos
AGENTES = {
    "Claude Code": ".claude/settings.json",
    "Cursor": ".cursorignore",
    "Gemini CLI": ".geminiignore",
    "Gemini Code Assist": ".aiexclude",
    "Windsurf": ".codeiumignore",
    "Aider": ".aiderignore",
}
ENV_GLOBS = [".env", ".env.*", "*.env", "*.pem", "*.key", "id_rsa", "id_ed25519", ".npmrc", ".pypirc"]
ENV_INOFENSIVOS = {".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults"}
IGNORAR_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vendor"}

PATRONES = [
    ("Llave de Anthropic", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    ("Llave de OpenAI", r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}"),
    ("Token de GitHub", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}"),
    ("Llave de AWS", r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    ("Llave de Google", r"AIza[0-9A-Za-z_\-]{35}"),
    ("Llave de Stripe", r"(?:sk|rk)_live_[0-9A-Za-z]{20,}"),
    ("Token de Slack", r"xox[abprs]-[0-9A-Za-z\-]{10,}"),
    ("Token de Hugging Face", r"hf_[A-Za-z0-9]{30,}"),
    ("Token de npm", r"npm_[A-Za-z0-9]{36}"),
    ("Llave privada", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("URL con contraseña", r"\b[a-z][a-z0-9+.\-]*://[^\s:/@'\"]+:([^\s@/'\"]{3,})@[^\s'\"]+"),
    ("Valor de secreto", r"(?i)[\"']?\b[A-Z0-9_]*(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)[A-Z0-9_]*\b[\"']?\s*[:=]\s*[\"']?([^\s\"'$<>{}]{12,})"),
]
PATRONES = [(n, re.compile(p)) for n, p in PATRONES]
FALSOS = re.compile(r"(?i)x{4,}|\*{4,}|your[_-]?|tu[_-]?|example|ejemplo|placeholder|changeme|dummy|<[^>]+>|\$\{|process\.env|os\.environ|getenv")


@dataclass
class Hallazgo:
    nivel: str      # alto | medio | bajo
    tipo: str
    archivo: str
    linea: int
    detalle: str
    arreglo: str


def tapar(s: str) -> str:
    s = s.strip()
    return s[:4] + "…" + s[-2:] if len(s) > 10 else "…"


def archivos(raiz: Path, globs: list[str]) -> list[Path]:
    vistos, out = set(), []
    for g in globs:
        for p in sorted(raiz.glob(g)):
            if p.is_file() and p not in vistos:
                vistos.add(p)
                out.append(p)
    return out


def buscar_secretos(texto: str) -> list[tuple[int, str, str]]:
    res = []
    for i, linea in enumerate(texto.splitlines(), 1):
        if len(linea) > 2000:
            continue
        for nombre, rx in PATRONES:
            m = rx.search(linea)
            if not m:
                continue
            valor = m.group(m.lastindex or 0)
            if FALSOS.search(valor) or (nombre == "Valor de secreto" and FALSOS.search(linea)):
                continue
            res.append((i, nombre, tapar(valor)))
            break
    return res


def env_reales(raiz: Path) -> list[Path]:
    out = []
    for dirpath, dirnames, filenames in os.walk(raiz):
        dirnames[:] = [d for d in dirnames if d not in IGNORAR_DIRS]
        for f in filenames:
            if f in ENV_INOFENSIVOS:
                continue
            if any(fnmatch.fnmatch(f, g) for g in ENV_GLOBS):
                out.append(Path(dirpath) / f)
    return sorted(out)


def leer(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def cubre(patrones: list[str], ruta: str) -> bool:
    """¿Un archivo tipo .gitignore cubre esta ruta? Respeta las negaciones (!)."""
    nombre = ruta.rsplit("/", 1)[-1]
    dentro = False
    for p in patrones:
        p = p.strip()
        if not p or p.startswith("#"):
            continue
        neg = p.startswith("!")
        p = p[1:] if neg else p
        p = p.lstrip("/").rstrip("/")
        while p.startswith("**/"):
            p = p[3:]
        if fnmatch.fnmatch(ruta, p) or fnmatch.fnmatch(nombre, p) or fnmatch.fnmatch(ruta, "**/" + p) or ruta.startswith(p + "/"):
            dentro = not neg
    return dentro


def negaciones(patrones: list[str]) -> list[str]:
    return [p.strip() for p in patrones if p.strip().startswith("!") and p.strip()[1:].lstrip("/") not in ENV_INOFENSIVOS
            and re.search(r"\.env|\.pem|\.key|secret", p, re.I)]


def claude_deniega(raiz: Path, ruta: str) -> bool:
    cfg = raiz / ".claude/settings.json"
    try:
        deny = json.loads(leer(cfg) or "{}").get("permissions", {}).get("deny", [])
    except (json.JSONDecodeError, AttributeError):
        return False
    for regla in deny:
        m = re.fullmatch(r"Read\((.+)\)", str(regla).strip())
        if m and cubre([m.group(1).replace("./", "", 1)], ruta):
            return True
    return False


def en_git(raiz: Path) -> set[str]:
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=raiz, capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return set(out.stdout.decode(errors="replace").split("\0")) if out.returncode == 0 else set()


def revisar(raiz: Path, agentes: list[str] | None = None) -> list[Hallazgo]:
    raiz = raiz.resolve()
    H: list[Hallazgo] = []
    rel = lambda p: p.relative_to(raiz).as_posix()

    for p in archivos(raiz, INSTRUCCIONES):
        for ln, tipo, val in buscar_secretos(leer(p)):
            H.append(Hallazgo("alto", tipo, rel(p), ln, f"{tipo} ({val}) en un archivo que el agente lee en cada sesión",
                              "Quítala de aquí, revócala con tu proveedor y pásala por variable de entorno"))
    for p in archivos(raiz, MCP):
        for ln, tipo, val in buscar_secretos(leer(p)):
            H.append(Hallazgo("alto", tipo, rel(p), ln, f"{tipo} ({val}) escrita en la configuración MCP",
                              'Usa "${NOMBRE_VARIABLE}" o el bloque "env" que lee del entorno, y revoca la llave'))

    envs = env_reales(raiz)
    tracked = en_git(raiz)
    gitignore = leer(raiz / ".gitignore").splitlines()
    activos = agentes or list(AGENTES)
    for p in envs:
        r = rel(p)
        if r in tracked:
            H.append(Hallazgo("alto", "Secreto en git", r, 0, "El archivo está guardado en el repositorio",
                              f"git rm --cached {r}, agrégalo a .gitignore y revoca lo que contenga"))
        elif not cubre(gitignore, r):
            H.append(Hallazgo("medio", "Falta en .gitignore", r, 0, "Nada impide subirlo por error",
                              "Corre agentleak --fix"))
        sin = []
        for ag in activos:
            arch = AGENTES[ag]
            ok = claude_deniega(raiz, r) if ag == "Claude Code" else cubre(leer(raiz / arch).splitlines(), r)
            if not ok:
                sin.append(ag)
        if sin:
            H.append(Hallazgo("medio", "Visible para agentes", r, 0, "Lo pueden leer: " + ", ".join(sin),
                              "Corre agentleak --fix para bloquearlo en cada agente"))

    for ag, arch in AGENTES.items():
        if arch.endswith("ignore") or arch.endswith("exclude"):
            for n in negaciones(leer(raiz / arch).splitlines()):
                H.append(Hallazgo("alto", "Excepción sospechosa", arch, 0,
                                  f"La regla «{n}» vuelve a dejar ver secretos a {ag}",
                                  "Bórrala; un agente o alguien pudo agregarla para saltarse el bloqueo"))
    orden = {"alto": 0, "medio": 1, "bajo": 2}
    return sorted(H, key=lambda h: (orden[h.nivel], h.archivo, h.linea))


BLOQUE = ["# agentleak: secretos fuera del alcance de los agentes", ".env", ".env.*", "*.env", "*.pem", "*.key",
          "!.env.example", "!.env.sample", "!.env.template"]


def agregar_lineas(p: Path, lineas: list[str]) -> bool:
    actual = leer(p).splitlines()
    faltan = [l for l in lineas if l not in actual]
    if not faltan or faltan == [lineas[0]]:
        return False
    p.parent.mkdir(parents=True, exist_ok=True)
    texto = "\n".join(actual).rstrip()
    p.write_text((texto + "\n\n" if texto else "") + "\n".join(faltan) + "\n", encoding="utf-8")
    return True


def arreglar(raiz: Path, agentes: list[str] | None = None) -> list[str]:
    raiz = raiz.resolve()
    hechos = []
    if agregar_lineas(raiz / ".gitignore", BLOQUE):
        hechos.append(".gitignore")
    for ag in agentes or list(AGENTES):
        arch = AGENTES[ag]
        if ag == "Claude Code":
            cfg = raiz / arch
            try:
                datos = json.loads(leer(cfg) or "{}")
            except json.JSONDecodeError:
                hechos.append(f"{arch} (no se tocó: el JSON no es válido)")
                continue
            deny = datos.setdefault("permissions", {}).setdefault("deny", [])
            nuevas = [f"Read(./{g})" for g in ["**/.env", "**/.env.*", "**/*.env", "**/*.pem", "**/*.key"] if f"Read(./{g})" not in deny]
            if nuevas:
                deny.extend(nuevas)
                cfg.parent.mkdir(parents=True, exist_ok=True)
                cfg.write_text(json.dumps(datos, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                hechos.append(arch)
        elif agregar_lineas(raiz / arch, BLOQUE):
            hechos.append(arch)
    return hechos


COLOR = {"alto": "\033[31m", "medio": "\033[33m", "bajo": "\033[36m"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agentleak", description="Revisa si tus secretos están expuestos a los agentes de IA de código.")
    ap.add_argument("ruta", nargs="?", default=".", help="carpeta del proyecto (por defecto, la actual)")
    ap.add_argument("--fix", action="store_true", help="bloquea los .env en .gitignore y en cada agente")
    ap.add_argument("--json", action="store_true", help="salida en JSON")
    ap.add_argument("--agentes", help="lista separada por comas: " + ", ".join(AGENTES))
    ap.add_argument("--falla-en", choices=["alto", "medio", "nunca"], default="alto", help="nivel que hace fallar (código de salida 1)")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    for flujo in (sys.stdout, sys.stderr):  # consolas de Windows sin UTF-8
        try:
            flujo.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    raiz = Path(a.ruta)
    if not raiz.is_dir():
        print(f"agentleak: no existe la carpeta {raiz}", file=sys.stderr)
        return 2
    agentes = None
    if a.agentes:
        agentes = [x.strip() for x in a.agentes.split(",") if x.strip()]
        malos = [x for x in agentes if x not in AGENTES]
        if malos:
            print("agentleak: agentes desconocidos: " + ", ".join(malos), file=sys.stderr)
            return 2
    hechos = arreglar(raiz, agentes) if a.fix else []
    H = revisar(raiz, agentes)
    if a.json:
        print(json.dumps({"version": __version__, "arreglados": hechos, "hallazgos": [asdict(h) for h in H]}, indent=2, ensure_ascii=False))
    else:
        tty = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        for f in hechos:
            print(f"✔ actualizado {f}")
        if not H:
            print("✔ Sin problemas: ningún secreto queda a la vista de los agentes.")
        for h in H:
            nivel = (COLOR[h.nivel] + h.nivel.upper() + "\033[0m") if tty else h.nivel.upper()
            lugar = f"{h.archivo}:{h.linea}" if h.linea else h.archivo
            print(f"{nivel:6} {lugar}\n       {h.detalle}\n       → {h.arreglo}")
        if H:
            print(f"\n{len(H)} hallazgo(s): {sum(h.nivel == 'alto' for h in H)} alto(s), {sum(h.nivel == 'medio' for h in H)} medio(s).")
    if a.falla_en == "nunca":
        return 0
    limite = {"alto": {"alto"}, "medio": {"alto", "medio"}}[a.falla_en]
    return 1 if any(h.nivel in limite for h in H) else 0


if __name__ == "__main__":
    sys.exit(main())
