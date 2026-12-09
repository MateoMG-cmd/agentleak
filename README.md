# agentleak

**¿Tu agente de IA puede ver tus llaves?** `agentleak` revisa un proyecto y te dice qué secretos quedan al alcance de Claude Code, Cursor, Gemini, Windsurf y Aider, y los bloquea con un comando.

```text
$ agentleak
ALTO   CLAUDE.md:2
       Llave de Stripe (sk_l…Df) en un archivo que el agente lee en cada sesión
       → Quítala de aquí, revócala con tu proveedor y pásala por variable de entorno
ALTO   .mcp.json:1
       Token de GitHub (ghp_…R8) escrita en la configuración MCP
       → Usa "${NOMBRE_VARIABLE}" o el bloque "env" que lee del entorno, y revoca la llave
ALTO   .cursorignore
       La regla «!.env» vuelve a dejar ver secretos a Cursor
       → Bórrala; un agente o alguien pudo agregarla para saltarse el bloqueo
MEDIO  .env
       Lo pueden leer: Claude Code, Cursor, Gemini CLI, Gemini Code Assist, Windsurf, Aider
       → Corre agentleak --fix para bloquearlo en cada agente

4 hallazgo(s): 3 alto(s), 1 medio(s).
```

Un solo archivo de Python, sin dependencias, que no manda nada a internet.

## El problema

`.gitignore` evita que tu `.env` se suba a git, pero no que un agente lo lea: los agentes de código leen directo del disco para entender tu proyecto, y lo que leen entra a su contexto, a sus registros y al historial de la conversación.

Además aparecieron lugares nuevos donde la gente pega llaves sin pensarlo:

- **Archivos de instrucciones** que el agente lee al iniciar cada sesión: `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules/`, `.github/copilot-instructions.md`, `.windsurfrules`…
- **Configuraciones de servidores MCP** con el token escrito tal cual: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`…
- **Excepciones en los archivos de bloqueo**, como un `!.env` en `.cursorignore`, que deshacen la protección sin que nadie lo note.

Los escáneres de secretos clásicos buscan llaves en el código que vas a subir; no revisan qué puede leer tu agente en tu computadora.

## Qué revisa

| Revisión | Nivel |
|---|---|
| Llaves en archivos de instrucciones para agentes | Alto |
| Llaves en configuraciones MCP | Alto |
| `.env`, `.pem`, `.key` guardados en git | Alto |
| Excepciones (`!.env`) en `.cursorignore`, `.aiexclude` y similares | Alto |
| Archivos de secretos que algún agente puede leer | Medio |
| Archivos de secretos que faltan en `.gitignore` | Medio |

Reconoce llaves de Anthropic, OpenAI, GitHub, AWS, Google, Stripe, Slack, Hugging Face y npm, llaves privadas, URLs con contraseña y variables tipo `API_KEY=` o `TOKEN:`. Ignora marcadores como `your_api_key`, `${TOKEN}` o `process.env.X`, y nunca imprime una llave completa.

## Qué arregla `--fix`

Bloquea `.env`, `.env.*`, `*.env`, `*.pem` y `*.key` (dejando visibles `.env.example` y similares) en:

| Agente | Archivo |
|---|---|
| Claude Code | `.claude/settings.json` → `permissions.deny` con `Read(...)` |
| Cursor | `.cursorignore` |
| Gemini CLI | `.geminiignore` |
| Gemini Code Assist | `.aiexclude` |
| Windsurf | `.codeiumignore` |
| Aider | `.aiderignore` |

y en `.gitignore`. Solo agrega líneas: conserva lo que ya tenías y se puede correr las veces que quieras. Lo que no arregla solo (una llave pegada en un archivo, una excepción sospechosa) te lo deja indicado, porque esas llaves ya hay que revocarlas.

## Instalar

```bash
pipx install git+https://github.com/MateoMG-cmd/agentleak
```

O sin instalar nada: descarga [`agentleak.py`](agentleak.py) y córrelo con `python3 agentleak.py`. Funciona en Windows, macOS y Linux con Python 3.8 o más nuevo.

## Usar

```bash
agentleak                       # revisa la carpeta actual
agentleak ruta/al/proyecto
agentleak --fix                 # bloquea los secretos en cada agente
agentleak --agentes "Claude Code,Cursor"   # solo los agentes que usas
agentleak --json                # para scripts
agentleak --falla-en medio      # también falla con hallazgos medios
```

Código de salida: `0` sin problemas, `1` si hay hallazgos del nivel indicado (por defecto, alto), `2` si hubo un error.

### Antes de cada commit (pre-commit)

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/MateoMG-cmd/agentleak
    rev: v1.0.0
    hooks:
      - id: agentleak
```

### En GitHub Actions

```yaml
- uses: actions/checkout@v4
- uses: MateoMG-cmd/agentleak@v1.0.0
  with:
    falla-en: alto
```

## Límites

- Busca patrones conocidos; una llave con un formato raro puede pasar. No sustituye a revocar y rotar llaves cuando ya se filtraron.
- Bloquear lectura en el agente reduce el riesgo, pero un agente con acceso a la terminal aún podría leer el archivo con un comando. Para secretos de producción, lo más seguro es no tenerlos en disco y pasarlos desde un gestor de secretos.

## Contribuir

Se agradecen issues y pull requests: más agentes, más formatos de llaves, menos falsos positivos. Corre las pruebas con:

```bash
python3 -m unittest discover -s tests -v
```

---

**English:** `agentleak` is a zero-dependency Python CLI that finds secrets exposed to AI coding agents: API keys pasted in agent instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules`…) and MCP configs, `.env` files committed to git, and `.env` files readable by Claude Code, Cursor, Gemini, Windsurf or Aider. `agentleak --fix` adds the right ignore rules for every agent. Works as a pre-commit hook and a GitHub Action.

## Licencia

MIT · Hecho por [MateoMG](https://github.com/MateoMG-cmd)
