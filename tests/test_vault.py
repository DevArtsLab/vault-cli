import tempfile
import unittest
from pathlib import Path
from typer.testing import CliRunner
from vault.cli import app
from vault.crypto import encrypt_file, decrypt_file
from vault.env import parse_env_file

runner = CliRunner()


class TestVault(unittest.TestCase):
    def test_crypto_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            test_file = Path(tmpdir) / "secret.txt"
            test_file.write_text("hello vault world", encoding="utf-8")
            password = "testpassword123"

            enc_path = encrypt_file(str(test_file), password)
            self.assertTrue(Path(enc_path).is_file())

            dec_bytes = decrypt_file(enc_path, password)
            self.assertEqual(dec_bytes.decode("utf-8"), "hello vault world")

    def test_cli_encrypt_decrypt(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            test_file = Path(tmpdir) / "data.txt"
            test_file.write_text("cli test data", encoding="utf-8")
            password = "testpassword123"

            res_enc = runner.invoke(
                app, ["encrypt", str(test_file), "--password", password]
            )
            self.assertEqual(res_enc.exit_code, 0)
            enc_file = Path(tmpdir) / "data.txt.encrypted"
            self.assertTrue(enc_file.is_file())

            out_file = Path(tmpdir) / "restored.txt"
            res_dec = runner.invoke(
                app,
                [
                    "decrypt",
                    str(enc_file),
                    "--password",
                    password,
                    "-o",
                    str(out_file),
                ],
            )
            self.assertEqual(res_dec.exit_code, 0)
            self.assertEqual(out_file.read_text(encoding="utf-8"), "cli test data")

    def test_env_passthrough_parsing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tpl = Path(tmpdir) / "test.env.tpl"
            tpl.write_text(
                "PLAIN_KEY=literal_val\n# COMMENT\nOTHER_KEY=12345\n",
                encoding="utf-8",
            )
            res = parse_env_file(tpl)
            self.assertEqual(res, {"PLAIN_KEY": "literal_val", "OTHER_KEY": "12345"})


if __name__ == "__main__":
    unittest.main()
