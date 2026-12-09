import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import agentleak as al  # noqa: E402

LLAVE_GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
LLAVE_ANT = "sk-ant-api03-" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def w(self, rel, txt):
        p = self.r / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")

    def tipos(self, **kw):
        return [(h.nivel, h.tipo, h.archivo) for h in al.revisar(self.r, **kw)]


class Secretos(Base):
    def test_llave_en_claude_md(self):
        self.w("CLAUDE.md", f"Usa este token para la API: {LLAVE_GH}\n")
        h = al.revisar(self.r)
        self.assertEqual((h[0].nivel, h[0].tipo, h[0].archivo, h[0].linea), ("alto", "Token de GitHub", "CLAUDE.md", 1))
        self.assertNotIn(LLAVE_GH, h[0].detalle)  # nunca imprime la llave completa

    def test_llave_en_reglas_de_cursor_y_mcp(self):
        self.w(".cursor/rules/api.mdc", f"ANTHROPIC_API_KEY={LLAVE_ANT}")
        self.w(".mcp.json", json.dumps({"mcpServers": {"gh": {"env": {"GITHUB_TOKEN": LLAVE_GH}}}}))
        t = self.tipos()
        self.assertIn(("alto", "Llave de Anthropic", ".cursor/rules/api.mdc"), t)
        self.assertIn(("alto", "Token de GitHub", ".mcp.json"), t)

    def test_marcadores_no_son_secretos(self):
        self.w("AGENTS.md", "API_KEY=your_api_key_here\nTOKEN: ${GITHUB_TOKEN}\nSECRET=xxxxxxxxxxxxxxxx\nprocess.env.API_KEY\n")
        self.w(".mcp.json", '{"env": {"API_KEY": "${API_KEY}"}}')
        self.assertEqual(al.revisar(self.r), [])

    def test_url_con_contrasena(self):
        self.w("GEMINI.md", "La base es postgres://admin:SuperClave123@db.example.io:5432/app\n")
        self.assertIn(("alto", "URL con contraseña", "GEMINI.md"), self.tipos())


class Env(Base):
    def test_env_sin_proteccion(self):
        self.w(".env", "X=1\n")
        t = self.tipos()
        self.assertIn(("medio", "Falta en .gitignore", ".env"), t)
        self.assertIn(("medio", "Visible para agentes", ".env"), t)

    def test_ejemplos_no_cuentan(self):
        self.w(".env.example", "X=\n")
        self.assertEqual(al.revisar(self.r), [])

    def test_fix_lo_cubre_todo_y_es_idempotente(self):
        self.w(".env", "X=1\n")
        self.w(".claude/settings.json", json.dumps({"model": "opus", "permissions": {"allow": ["Bash(ls)"]}}))
        hechos = al.arreglar(self.r)
        self.assertIn(".cursorignore", hechos)
        self.assertEqual(al.revisar(self.r), [])
        cfg = json.loads((self.r / ".claude/settings.json").read_text())
        self.assertEqual(cfg["model"], "opus")  # conserva lo que ya había
        self.assertIn("Read(./**/.env)", cfg["permissions"]["deny"])
        self.assertEqual(al.arreglar(self.r), [])  # segunda vez no cambia nada

    def test_negacion_sospechosa(self):
        self.w(".cursorignore", ".env\n!.env\n")
        self.assertIn(("alto", "Excepción sospechosa", ".cursorignore"), self.tipos())

    def test_cubre_respeta_negaciones(self):
        self.assertTrue(al.cubre([".env.*"], "api/.env.local"))
        self.assertFalse(al.cubre([".env.*", "!.env.local"], ".env.local"))

    def test_solo_algunos_agentes(self):
        self.w(".env", "X=1\n")
        self.w(".gitignore", ".env\n")
        self.w(".cursorignore", ".env\n")
        self.assertEqual(al.revisar(self.r, agentes=["Cursor"]), [])

    def test_env_guardado_en_git(self):
        self.w(".env", "X=1\n")
        try:
            subprocess.run(["git", "init", "-q"], cwd=self.r, check=True)
            subprocess.run(["git", "add", ".env"], cwd=self.r, check=True)
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("git no disponible")
        self.assertIn(("alto", "Secreto en git", ".env"), self.tipos())


class CLI(Base):
    def test_codigos_de_salida(self):
        self.assertEqual(al.main([str(self.r)]), 0)
        self.w("CLAUDE.md", LLAVE_GH)
        self.assertEqual(al.main([str(self.r), "--json"]), 1)
        self.assertEqual(al.main([str(self.r), "--falla-en", "nunca"]), 0)
        self.assertEqual(al.main([str(self.r / "no-existe")]), 2)


if __name__ == "__main__":
    unittest.main()
