"""Pruebas del registro de cuentas DosisLab (live manifest + ciclo de vida efimero)."""

from __future__ import annotations

import base64
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generar_licencia as gl  # noqa: E402
import manage_accounts_registry as reg  # noqa: E402


class LiveRegistryManifestTest(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = json.loads(reg.MANIFEST_PATH.read_text(encoding="utf-8"))

    def test_signature_and_consistency(self) -> None:
        self.assertEqual(reg.verify_manifest(self.manifest), [])

    def test_tampered_plan_is_rejected(self) -> None:
        if not self.manifest["accounts"]:
            self.skipTest("Manifiesto sin cuentas")
        bad = copy.deepcopy(self.manifest)
        bad["accounts"][0]["plan"] = "BASICO" if bad["accounts"][0]["plan"] == "PRO" else "PRO"
        self.assertFalse(reg.verify_manifest_signature(bad))

    def test_tampered_active_device_is_rejected(self) -> None:
        if not self.manifest["accounts"]:
            self.skipTest("Manifiesto sin cuentas")
        bad = copy.deepcopy(self.manifest)
        other = "DL-N5JG-5SYM" if bad["accounts"][0]["active_device_id"] != "DL-N5JG-5SYM" else "DL-5JGM-6QDY"
        bad["accounts"][0]["active_device_id"] = other
        self.assertFalse(reg.verify_manifest_signature(bad))

    def test_wrong_signature_is_rejected(self) -> None:
        bad = copy.deepcopy(self.manifest)
        sig = bytearray(base64.b64decode(bad["signature_ecdsa_b64"]))
        sig[10] ^= 0x01
        bad["signature_ecdsa_b64"] = base64.b64encode(bytes(sig)).decode("ascii")
        self.assertFalse(reg.verify_manifest_signature(bad))

    def test_seeded_demo_accounts_if_present(self) -> None:
        by_id = {a["account_id"]: a for a in self.manifest["accounts"]}
        raw_text = json.dumps(self.manifest)
        if "demo.pro@dosislab.pe" in by_id and by_id["demo.pro@dosislab.pe"].get("status") == "ACTIVE":
            demo = by_id["demo.pro@dosislab.pe"]
            self.assertTrue(reg.check_pin(demo, "246810"))
            self.assertFalse(reg.check_pin(demo, "246811"))
            self.assertNotIn("246810", raw_text)
            info = gl.verify_account_lease_token(
                reg.PUBLIC_KEY_B64, demo["signed_lease_token"], demo["active_device_id"], demo["account_id"]
            )
            self.assertEqual((info["plan_code"], info["device_epoch"]), (demo["plan"], demo["device_epoch"]))
            with self.assertRaises(ValueError):
                gl.verify_account_lease_token(reg.PUBLIC_KEY_B64, demo["signed_lease_token"], "DL-N5JG-5SYM")
            with self.assertRaises(ValueError):
                gl.verify_account_lease_token(
                    reg.PUBLIC_KEY_B64, demo["signed_lease_token"], demo["active_device_id"], "otra@dosislab.pe"
                )
        if "maria.migrada@dosislab.pe" in by_id:
            maria = by_id["maria.migrada@dosislab.pe"]
            self.assertTrue(reg.check_pin(maria, "135790"))
            self.assertNotIn("135790", raw_text)
            self.assertEqual(maria["device_epoch"], 2)
            self.assertEqual(maria["active_device_id"], "DL-N5JG-5SYM")
            self.assertEqual([r["device_id"] for r in maria["revoked_devices"]], ["DL-FDNX-FGJS"])
            with self.assertRaises(ValueError):
                gl.verify_account_lease_token(reg.PUBLIC_KEY_B64, maria["signed_lease_token"], "DL-FDNX-FGJS")


class EphemeralLifecycleTest(unittest.TestCase):
    """Prueba todos los subcomandos CLI y compatibilidad v2 usando un par ECDSA efimero."""

    def test_full_account_migration_and_revocation_lifecycle(self) -> None:
        priv = ec.generate_private_key(ec.SECP256R1())
        pub_b64 = gl._public_b64_of(priv)
        dev_a = "DL-5JGM-6QDY"
        dev_b = "DL-N5JG-5SYM"

        with tempfile.TemporaryDirectory() as tmpdir:
            manifest_path = Path(tmpdir) / "manifest.json"
            summary_path = Path(tmpdir) / "summary.md"

            with mock.patch.object(reg, "PUBLIC_KEY_B64", pub_b64), \
                 mock.patch.object(gl, "load_private_key_from_env_or_file", return_value=priv):
                # 1. init-manifest
                rc = reg.main(["--manifest", str(manifest_path), "init-manifest"])
                self.assertEqual(rc, 0)

                # 2. upsert-account (crear cuenta en telefono A, epoca 1)
                rc = reg.main([
                    "--manifest", str(manifest_path),
                    "--summary-file", str(summary_path),
                    "upsert-account",
                    "--account-id", "Dr.Carlos@UNAP.edu.pe",
                    "--display-name", "Dr. Carlos",
                    "--pin", "987654",
                    "--plan", "PRO",
                    "--device-id", dev_a,
                    "--duration-days", "30",
                ])
                self.assertEqual(rc, 0)
                self.assertEqual(reg.main(["--manifest", str(manifest_path), "verify-manifest"]), 0)
                self.assertEqual(
                    reg.main(["--manifest", str(manifest_path), "check-pin",
                              "--account-id", "dr.carlos@unap.edu.pe", "--pin", "987654"]),
                    0,
                )

                # 3. transfer-device con PIN incorrecto debe fallar
                rc_bad = reg.main([
                    "--manifest", str(manifest_path),
                    "transfer-device",
                    "--account-id", "dr.carlos@unap.edu.pe",
                    "--new-device-id", dev_b,
                    "--pin", "000000",
                ])
                self.assertNotEqual(rc_bad, 0)

                # 4. transfer-device correcto (telefono perdido A -> telefono nuevo B, epoca 2)
                rc_ok = reg.main([
                    "--manifest", str(manifest_path),
                    "--summary-file", str(summary_path),
                    "transfer-device",
                    "--account-id", "dr.carlos@unap.edu.pe",
                    "--new-device-id", dev_b,
                    "--pin", "987654",
                ])
                self.assertEqual(rc_ok, 0)
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
                acc = data["accounts"][0]
                self.assertEqual(acc["active_device_id"], dev_b)
                self.assertEqual(acc["device_epoch"], 2)
                self.assertEqual([r["device_id"] for r in acc["revoked_devices"]], [dev_a])
                # Telefono B verifica DLA3; telefono A es rechazado
                info_b = gl.verify_account_lease_token(pub_b64, acc["signed_lease_token"], dev_b, acc["account_id"])
                self.assertEqual(info_b["device_epoch"], 2)
                with self.assertRaises(ValueError):
                    gl.verify_account_lease_token(pub_b64, acc["signed_lease_token"], dev_a, acc["account_id"])

                # 5. revoke-account revoca el telefono B y deja sin lease
                rc_rev = reg.main([
                    "--manifest", str(manifest_path),
                    "revoke-account",
                    "--account-id", "dr.carlos@unap.edu.pe",
                ])
                self.assertEqual(rc_rev, 0)
                self.assertEqual(reg.main(["--manifest", str(manifest_path), "verify-manifest"]), 0)
                data_rev = json.loads(manifest_path.read_text(encoding="utf-8"))
                self.assertEqual(data_rev["accounts"][0]["status"], "REVOKED")
                self.assertEqual(data_rev["accounts"][0]["signed_lease_token"], "-")
                self.assertIn("TRANSFERIDA", summary_path.read_text(encoding="utf-8"))

    def test_v2_offline_tokens_compatibility(self) -> None:
        priv = ec.generate_private_key(ec.SECP256R1())
        pub_b64 = gl._public_b64_of(priv)
        dev = "DL-5JGM-6QDY"
        tok_b = gl.generate_activation_code(priv, dev, gl.TIER_BASICO_S5, 30 * 1440)
        tok_p = gl.generate_activation_code(priv, dev, gl.TIER_PRO_S18, 90 * 1440)
        self.assertTrue(tok_b["activation_code"].startswith("DLB5."))
        self.assertTrue(tok_p["activation_code"].startswith("DLP18."))
        self.assertTrue(gl.verify_activation_code(pub_b64, tok_b["activation_code"], dev)["valid"])
        self.assertTrue(gl.verify_activation_code(pub_b64, tok_p["activation_code"], dev)["valid"])


if __name__ == "__main__":
    unittest.main()
