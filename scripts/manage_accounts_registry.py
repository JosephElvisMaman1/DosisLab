"""Registro serverless de cuentas DosisLab (GitHub Actions) con dispositivo unico activo.

Mantiene registry/dosislab_accounts_manifest.json firmado con ECDSA P-256 (misma llave
publica que la app Android). Un usuario que pierde su telefono recupera su cuenta en otro:
`transfer-device` incrementa `device_epoch`, mueve el telefono viejo a `revoked_devices`
y re-firma todo; el telefono viejo pierde el acceso al sincronizar el manifiesto.

FORMATO DE FIRMA DEL MANIFIESTO (bytes exactos, sin canonicalizar JSON)
-----------------------------------------------------------------------
signature_ecdsa_b64 = Base64 estandar (con padding) de la firma ECDSA P-256 SHA-256 en
formato P1363 (r||s, 64 bytes) sobre los bytes UTF-8 de este texto (saltos de linea LF):

    DLMANIFEST3\\n
    manifest_version=<int>\\n
    generated_at_epoch_ms=<int>\\n
    A|<account_id>|<display_name>|<plan>|<status>|<active_device_id>|<device_epoch>|
      <issued_at_epoch_ms>|<expires_at_epoch_ms>|<offline_grace_days>|<revoked>|
      <recovery_pin_salt_hex>|<recovery_pin_pbkdf2>|<pbkdf2_iterations>|<lease>\\n
      (una linea por cuenta, en UNA sola linea fisica, cuentas ordenadas por account_id)

    <revoked> = "<device_id>:<epoch>:<revoked_at_epoch_ms>" separados por "," en el orden
                almacenado, o "-" si no hay.
    <lease>   = signed_lease_token (DLA3.*) o "-" cuando status == REVOKED.

Token DLA3 (92 bytes crudos, ver generar_licencia.py): payload28 BIG-ENDIAN
  u8 version=3 | u8 tier | 8B account_tag | 5B device_tag | u32 device_epoch |
  u32 issued_min | u32 duration_min | u8 offline_grace_days   + firma P1363 (64 B)

PIN de recuperacion: PBKDF2-HMAC-SHA256(pin.strip() UTF-8, salt=bytes.fromhex(salt),
iterations=120000, dkLen=32) en hexadecimal minuscula. El PIN en claro jamas se guarda.

Llave privada: variable DOSISLAB_ECDSA_PRIVATE_KEY_PEM (secreto de Actions) o
.keys/dosislab_ecdsa_private.pem local. verify-manifest solo usa la llave publica.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generar_licencia as gl  # noqa: E402

MANIFEST_PATH = gl.PROJECT_ROOT / "registry" / "dosislab_accounts_manifest.json"
MANIFEST_VERSION = 3
PBKDF2_ITERATIONS = 120_000
DEFAULT_GRACE_DAYS = 7
DEFAULT_DURATION_DAYS = 30
PUBLIC_KEY_B64 = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEd2ifGcWwZ+k3rmukS5UL94xrWfmE8b52nSxifzQElCsFoLeGLB8j3el"
    "SHd+Rn8NLKQRqGFks+T4rrUEjaV2Seg=="
)
STATUS_ACTIVE = "ACTIVE"
STATUS_REVOKED = "REVOKED"
PLANS = ("BASICO", "PRO")
MINUTE_MS = 60_000
_FORBIDDEN = re.compile(r"[|\r\n]")


# ---------------------------------------------------------------- utilidades
def now_ms() -> int:
    return int(time.time() * 1000)


def floor_minute(ms: int) -> int:
    return ms - (ms % MINUTE_MS)


def hash_pin(pin: str, salt_hex: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", pin.strip().encode("utf-8"), bytes.fromhex(salt_hex), iterations, 32
    ).hex()


def check_pin(account: dict[str, Any], pin: str) -> bool:
    expected = hash_pin(pin, account["recovery_pin_salt_hex"], account["pbkdf2_iterations"])
    return hmac.compare_digest(expected, account["recovery_pin_pbkdf2"])


def validate_pin(pin: str) -> str:
    clean = pin.strip()
    if len(clean) < 6 or len(clean) > 64:
        raise ValueError("El PIN / codigo de recuperacion debe tener entre 6 y 64 caracteres.")
    return clean


def clean_text(value: str, field: str) -> str:
    value = value.strip()
    if not value or _FORBIDDEN.search(value) or len(value) > 80:
        raise ValueError(f"{field} invalido (vacio, >80 caracteres o con '|' / saltos de linea).")
    return value


# ---------------------------------------------------------------- firma canonica
def canonical_message(manifest: dict[str, Any]) -> bytes:
    lines = [
        "DLMANIFEST3",
        f"manifest_version={int(manifest['manifest_version'])}",
        f"generated_at_epoch_ms={int(manifest['generated_at_epoch_ms'])}",
    ]
    for acc in sorted(manifest["accounts"], key=lambda a: a["account_id"]):
        revoked = ",".join(
            f"{r['device_id']}:{int(r['epoch'])}:{int(r['revoked_at_epoch_ms'])}"
            for r in acc["revoked_devices"]
        ) or "-"
        lease = acc["signed_lease_token"] if acc["status"] != STATUS_REVOKED else "-"
        fields = [
            "A",
            acc["account_id"],
            acc["display_name"],
            acc["plan"],
            acc["status"],
            acc["active_device_id"],
            str(int(acc["device_epoch"])),
            str(int(acc["issued_at_epoch_ms"])),
            str(int(acc["expires_at_epoch_ms"])),
            str(int(acc["offline_grace_days"])),
            revoked,
            acc["recovery_pin_salt_hex"],
            acc["recovery_pin_pbkdf2"],
            str(int(acc["pbkdf2_iterations"])),
            lease or "-",
        ]
        for f in fields:
            if _FORBIDDEN.search(f):
                raise ValueError("Campo con caracter prohibido en el manifiesto.")
        lines.append("|".join(fields))
    return ("\n".join(lines) + "\n").encode("utf-8")


def sign_manifest(manifest: dict[str, Any], priv: Any) -> None:
    manifest["signature_ecdsa_b64"] = base64.b64encode(
        gl.sign_p1363(priv, canonical_message(manifest))
    ).decode("ascii")


def verify_manifest_signature(manifest: dict[str, Any], pub_b64: str | None = None) -> bool:
    try:
        sig = base64.b64decode(manifest["signature_ecdsa_b64"], validate=True)
        return gl.verify_p1363(PUBLIC_KEY_B64 if pub_b64 is None else pub_b64, canonical_message(manifest), sig)
    except Exception:
        return False


# ---------------------------------------------------------------- persistencia
def load_manifest(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"No existe {path}. Ejecuta init-manifest primero.")
    return json.loads(path.read_text(encoding="utf-8"))


def save_manifest(manifest: dict[str, Any], path: Path, priv: Any) -> None:
    manifest["manifest_version"] = MANIFEST_VERSION
    manifest["generated_at_epoch_ms"] = max(
        now_ms(), int(manifest.get("generated_at_epoch_ms", 0)) + 1
    )
    manifest["public_key_x509_b64"] = PUBLIC_KEY_B64
    manifest["accounts"].sort(key=lambda a: a["account_id"])
    sign_manifest(manifest, priv)
    ordered = {
        "manifest_version": manifest["manifest_version"],
        "generated_at_epoch_ms": manifest["generated_at_epoch_ms"],
        "signature_ecdsa_b64": manifest["signature_ecdsa_b64"],
        "public_key_x509_b64": manifest["public_key_x509_b64"],
        "accounts": manifest["accounts"],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(ordered, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    if not verify_manifest_signature(load_manifest(path)):
        raise RuntimeError("La firma recien generada no verifica: llave privada no corresponde a la publica.")


def find_account(manifest: dict[str, Any], account_id: str) -> dict[str, Any] | None:
    key = gl.normalize_account_id(account_id)
    return next((a for a in manifest["accounts"] if a["account_id"] == key), None)


def device_owner(manifest: dict[str, Any], device_id: str) -> str | None:
    for a in manifest["accounts"]:
        if a["status"] == STATUS_ACTIVE and a["active_device_id"] == device_id:
            return a["account_id"]
    return None


def refresh_lease(
    acc: dict[str, Any], priv: Any, issued_ms: int, expires_ms: int
) -> None:
    issued_ms = floor_minute(issued_ms)
    expires_ms = floor_minute(expires_ms)
    duration_min = (expires_ms - issued_ms) // MINUTE_MS
    acc["issued_at_epoch_ms"] = issued_ms
    acc["expires_at_epoch_ms"] = expires_ms
    acc["signed_lease_token"] = gl.generate_account_lease_token(
        priv,
        acc["account_id"],
        acc["active_device_id"],
        acc["plan"],
        acc["device_epoch"],
        issued_ms // MINUTE_MS,
        duration_min,
        acc["offline_grace_days"],
    )


# ---------------------------------------------------------------- operaciones
def op_upsert(
    manifest: dict[str, Any], priv: Any, account_id: str, display_name: str | None,
    pin: str | None, plan: str, device_id: str | None, duration_days: float,
    grace_days: int | None,
) -> str:
    if plan not in PLANS:
        raise ValueError("plan debe ser BASICO o PRO.")
    if duration_days <= 0 or duration_days > 3650:
        raise ValueError("duration_days debe estar entre 0 y 3650.")
    key = gl.normalize_account_id(account_id)
    acc = find_account(manifest, key)
    issued = now_ms()
    expires = issued + int(duration_days * 86_400_000)
    if acc is None:
        if not device_id or not pin or not display_name:
            raise ValueError("Cuenta nueva: display_name, PIN y device_id son obligatorios.")
        canonical_dev, _ = gl.parse_and_validate_device_code(device_id)
        owner = device_owner(manifest, canonical_dev)
        if owner:
            raise ValueError(f"{canonical_dev} ya esta activo en la cuenta {owner}.")
        salt = secrets.token_hex(16)
        acc = {
            "account_id": key,
            "display_name": clean_text(display_name, "display_name"),
            "recovery_pin_salt_hex": salt,
            "recovery_pin_pbkdf2": hash_pin(validate_pin(pin), salt),
            "pbkdf2_iterations": PBKDF2_ITERATIONS,
            "plan": plan,
            "status": STATUS_ACTIVE,
            "active_device_id": canonical_dev,
            "device_epoch": 1,
            "issued_at_epoch_ms": 0,
            "expires_at_epoch_ms": 0,
            "offline_grace_days": DEFAULT_GRACE_DAYS if grace_days is None else grace_days,
            "revoked_devices": [],
            "signed_lease_token": "-",
        }
        manifest["accounts"].append(acc)
        action = "CREADA"
    else:
        if device_id:
            canonical_dev, _ = gl.parse_and_validate_device_code(device_id)
            if canonical_dev != acc["active_device_id"]:
                raise ValueError("Cambiar de telefono requiere transfer-device (revoca el anterior).")
        if pin and not check_pin(acc, pin):
            raise ValueError("PIN incorrecto para renovar la cuenta.")
        if display_name:
            acc["display_name"] = clean_text(display_name, "display_name")
        acc["plan"] = plan
        if acc["status"] == STATUS_REVOKED:
            acc["revoked_devices"] = [
                r for r in acc["revoked_devices"] if r["device_id"] != acc["active_device_id"]
            ]
            acc["device_epoch"] += 1
        acc["status"] = STATUS_ACTIVE
        if grace_days is not None:
            acc["offline_grace_days"] = grace_days
        action = "RENOVADA"
    refresh_lease(acc, priv, issued, expires)
    return f"{action}: {key} plan={plan} dispositivo={acc['active_device_id']} epoca={acc['device_epoch']}"


def op_transfer(
    manifest: dict[str, Any], priv: Any, account_id: str, new_device_id: str,
    pin: str | None, duration_days: float | None, admin_override: bool,
) -> str:
    acc = find_account(manifest, account_id)
    if acc is None:
        raise ValueError("La cuenta no existe.")
    if acc["status"] != STATUS_ACTIVE:
        raise ValueError("La cuenta esta revocada; renueva con upsert-account primero.")
    if not admin_override and not (pin and check_pin(acc, pin)):
        raise ValueError("PIN / codigo de recuperacion incorrecto: transferencia rechazada.")
    new_dev, _ = gl.parse_and_validate_device_code(new_device_id)
    old_dev = acc["active_device_id"]
    if new_dev == old_dev:
        raise ValueError("El nuevo telefono es el mismo que ya esta activo.")
    owner = device_owner(manifest, new_dev)
    if owner:
        raise ValueError(f"{new_dev} ya esta activo en la cuenta {owner}.")
    ts = now_ms()
    acc["revoked_devices"].append(
        {"device_id": old_dev, "epoch": acc["device_epoch"], "revoked_at_epoch_ms": ts}
    )
    acc["active_device_id"] = new_dev
    acc["revoked_devices"] = [r for r in acc["revoked_devices"] if r["device_id"] != new_dev]
    acc["device_epoch"] += 1
    if duration_days and duration_days > 0:
        expires = ts + int(duration_days * 86_400_000)
    else:
        expires = max(acc["expires_at_epoch_ms"], ts + MINUTE_MS * 2)
    refresh_lease(acc, priv, ts, expires)
    return (
        f"TRANSFERIDA: {acc['account_id']} {old_dev} (epoca {acc['device_epoch'] - 1}, REVOCADO) "
        f"-> {new_dev} (epoca {acc['device_epoch']})"
    )


def op_revoke(manifest: dict[str, Any], priv: Any, account_id: str) -> str:
    acc = find_account(manifest, account_id)
    if acc is None:
        raise ValueError("La cuenta no existe.")
    ts = now_ms()
    acc["status"] = STATUS_REVOKED
    acc["device_epoch"] += 1
    acc["revoked_devices"].append(
        {"device_id": acc["active_device_id"], "epoch": acc["device_epoch"] - 1, "revoked_at_epoch_ms": ts}
    )
    acc["signed_lease_token"] = "-"
    acc["expires_at_epoch_ms"] = floor_minute(ts)
    return f"REVOCADA: {acc['account_id']} (dispositivo {acc['active_device_id']} sin acceso)"


# ---------------------------------------------------------------- verificacion
def verify_manifest(manifest: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    if manifest.get("manifest_version") != MANIFEST_VERSION:
        problems.append("manifest_version inesperada")
    if manifest.get("public_key_x509_b64") != PUBLIC_KEY_B64:
        problems.append("public_key_x509_b64 no coincide con la llave de la app")
    if not verify_manifest_signature(manifest):
        problems.append("FIRMA DEL MANIFIESTO INVALIDA")
        return problems
    seen: dict[str, str] = {}
    for acc in manifest["accounts"]:
        aid = acc["account_id"]
        if acc["status"] == STATUS_ACTIVE:
            dev = acc["active_device_id"]
            if dev in seen:
                problems.append(f"{dev} activo en {seen[dev]} y {aid}")
            seen[dev] = aid
            if dev in [r["device_id"] for r in acc["revoked_devices"] if r["epoch"] == acc["device_epoch"]]:
                problems.append(f"{aid}: dispositivo activo figura revocado en su epoca")
            try:
                info = gl.verify_account_lease_token(
                    PUBLIC_KEY_B64, acc["signed_lease_token"], dev, aid
                )
                if info["device_epoch"] != acc["device_epoch"]:
                    problems.append(f"{aid}: epoca del token != device_epoch")
                if info["plan_code"] != acc["plan"]:
                    problems.append(f"{aid}: plan del token != plan")
                if info["expires_epoch_ms"] != acc["expires_at_epoch_ms"]:
                    problems.append(f"{aid}: vencimiento del token != expires_at_epoch_ms")
            except ValueError as exc:
                problems.append(f"{aid}: token DLA3 invalido ({exc})")
        epochs = [r["epoch"] for r in acc["revoked_devices"]]
        if epochs != sorted(epochs) or (epochs and max(epochs) >= acc["device_epoch"] and acc["status"] == STATUS_ACTIVE):
            problems.append(f"{aid}: epocas revocadas inconsistentes")
        if len(acc["recovery_pin_pbkdf2"]) != 64 or len(acc["recovery_pin_salt_hex"]) < 32:
            problems.append(f"{aid}: PBKDF2/salt con formato invalido")
    return problems


def summary_md(manifest: dict[str, Any], message: str) -> str:
    rows = [
        "### Registro de cuentas DosisLab",
        "",
        f"- Operacion: `{message}`",
        f"- manifest_version: `{manifest['manifest_version']}`  generated_at_epoch_ms: `{manifest['generated_at_epoch_ms']}`",
        "",
        "| Cuenta | Plan | Estado | Dispositivo activo | Epoca | Revocados | Vence (UTC) |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in manifest["accounts"]:
        exp = time.strftime("%Y-%m-%d %H:%M", time.gmtime(a["expires_at_epoch_ms"] / 1000))
        rev = ", ".join(f"{r['device_id']}@{r['epoch']}" for r in a["revoked_devices"]) or "-"
        rows.append(
            f"| {a['account_id']} | {a['plan']} | {a['status']} | {a['active_device_id']} | "
            f"{a['device_epoch']} | {rev} | {exp} |"
        )
    return "\n".join(rows) + "\n"


# ---------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Registro firmado de cuentas DosisLab")
    p.add_argument("--manifest", type=Path, default=MANIFEST_PATH)
    p.add_argument("--summary-file", type=Path, help="Anexa resumen Markdown (GITHUB_STEP_SUMMARY)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init-manifest", help="Crea un manifiesto vacio firmado")
    s.add_argument("--force", action="store_true")

    s = sub.add_parser("upsert-account", help="Crea o renueva una cuenta")
    s.add_argument("--account-id", required=True)
    s.add_argument("--display-name")
    s.add_argument("--pin")
    s.add_argument("--plan", choices=PLANS, required=True)
    s.add_argument("--device-id")
    s.add_argument("--duration-days", type=float, default=DEFAULT_DURATION_DAYS)
    s.add_argument("--grace-days", type=int)

    s = sub.add_parser("transfer-device", help="Telefono perdido: mueve la cuenta a otro telefono")
    s.add_argument("--account-id", required=True)
    s.add_argument("--new-device-id", required=True)
    s.add_argument("--pin")
    s.add_argument("--duration-days", type=float)
    s.add_argument("--admin-override", action="store_true", help="Sin PIN (soporte verifico identidad)")

    s = sub.add_parser("revoke-account")
    s.add_argument("--account-id", required=True)

    sub.add_parser("verify-manifest", help="Verifica firma, tokens y consistencia (solo llave publica)")

    s = sub.add_parser("check-pin", help="Comprueba un PIN contra el hash PBKDF2")
    s.add_argument("--account-id", required=True)
    s.add_argument("--pin", required=True)

    s = sub.add_parser("seed-demo", help="Siembra las 2 cuentas de prueba documentadas")
    s.add_argument("--force", action="store_true")

    a = p.parse_args(argv)
    path: Path = a.manifest

    try:
        if a.cmd == "verify-manifest":
            manifest = load_manifest(path)
            problems = verify_manifest(manifest)
            if problems:
                print("MANIFIESTO INVALIDO:\n- " + "\n- ".join(problems), file=sys.stderr)
                return 1
            print(f"OK: firma ECDSA valida, {len(manifest['accounts'])} cuenta(s), "
                  f"generated_at_epoch_ms={manifest['generated_at_epoch_ms']}")
            return 0

        if a.cmd == "check-pin":
            acc = find_account(load_manifest(path), a.account_id)
            ok = acc is not None and check_pin(acc, a.pin)
            print("PIN CORRECTO" if ok else "PIN INCORRECTO")
            return 0 if ok else 1

        priv = gl.load_private_key_from_env_or_file()
        if gl._public_b64_of(priv) != PUBLIC_KEY_B64:
            raise RuntimeError("La llave privada no corresponde a la llave publica embebida en la app.")

        if a.cmd == "init-manifest":
            if path.exists() and not a.force:
                raise RuntimeError("El manifiesto ya existe (usa --force).")
            manifest = {"manifest_version": MANIFEST_VERSION, "generated_at_epoch_ms": 0, "accounts": []}
            message = "manifiesto inicializado"
        elif a.cmd == "seed-demo":
            if path.exists() and not a.force:
                raise RuntimeError("El manifiesto ya existe (usa --force).")
            manifest = {"manifest_version": MANIFEST_VERSION, "generated_at_epoch_ms": 0, "accounts": []}
            msgs = [
                op_upsert(manifest, priv, "demo.pro@dosislab.pe", "Demo Pro", "246810",
                          "PRO", "DL-5JGM-6QDY", 365, DEFAULT_GRACE_DAYS),
                op_upsert(manifest, priv, "maria.migrada@dosislab.pe", "Maria Migrada", "135790",
                          "PRO", gl.derive_device_code_from_android_id("seed-telefono-viejo-maria"),
                          365, DEFAULT_GRACE_DAYS),
            ]
            msgs.append(op_transfer(manifest, priv, "maria.migrada@dosislab.pe", "DL-N5JG-5SYM",
                                    "135790", None, False))
            message = " | ".join(msgs)
        else:
            manifest = load_manifest(path)
            if not verify_manifest_signature(manifest):
                raise RuntimeError("El manifiesto existente tiene firma invalida; abortado.")
            if a.cmd == "upsert-account":
                message = op_upsert(manifest, priv, a.account_id, a.display_name, a.pin, a.plan,
                                    a.device_id, a.duration_days, a.grace_days)
            elif a.cmd == "transfer-device":
                message = op_transfer(manifest, priv, a.account_id, a.new_device_id, a.pin,
                                      a.duration_days, a.admin_override)
            else:
                message = op_revoke(manifest, priv, a.account_id)

        save_manifest(manifest, path, priv)
        problems = verify_manifest(load_manifest(path))
        if problems:
            raise RuntimeError("Verificacion posterior fallida: " + "; ".join(problems))
        print(message)
        if a.summary_file:
            with a.summary_file.open("a", encoding="utf-8") as fh:
                fh.write(summary_md(load_manifest(path), message))
        return 0
    except (ValueError, RuntimeError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
