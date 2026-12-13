"""Herramienta Administradora de Licencias DosisLab v2.0 (Offline ECDSA P-256 por Device ID).

Permite generar códigos de activación atados al ID único del celular (DL-XXXX-XXXX)
con duración 100% configurable (minutos, horas, días o meses) para:
  - Plan BÁSICO (S/ 5): libera consulta clínica esencial.
  - Plan PRO COMPLETO (S/ 18): libera absolutamente todo sin límites.

Seguridad:
  - La llave privada (.keys/dosislab_ecdsa_private.pem) vive SOLO en tu PC (.gitignore).
  - La app Android solo contiene la llave pública X.509 para verificar firmas 100% sin internet.
  - Un código emitido para DL-AAAA-BBBB es rechazado matemáticamente en cualquier otro teléfono.

Uso interactivo (recomendado para ventas por WhatsApp / Yape / Plin):
  python scripts/generar_licencia.py

Uso rápido por línea de comandos:
  python scripts/generar_licencia.py --device DL-8K4M-29PR --plan BASICO --days 30
  python scripts/generar_licencia.py --device DL-8K4M-29PR --plan PRO --days 30
  python scripts/generar_licencia.py --device DL-8K4M-29PR --plan PRO --hours 24
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
KEYS_DIR = PROJECT_ROOT / ".keys"
PRIVATE_KEY_PATH = KEYS_DIR / "dosislab_ecdsa_private.pem"
PUBLIC_KEY_B64_PATH = KEYS_DIR / "dosislab_ecdsa_public_b64.txt"
LEDGER_PATH = KEYS_DIR / "historial_licencias_emitidas.jsonl"

ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
DEVICE_HMAC_SECRET = b"DosisLab-DeviceBind-v2.0"
TOKEN_VERSION = 2
PRIVATE_KEY_ENV = "DOSISLAB_ECDSA_PRIVATE_KEY_PEM"

# --- Token v3 de cuenta (DLA3): cuenta + dispositivo + época de transferencia ---
TOKEN_V3_VERSION = 3
TOKEN_V3_PREFIX = "DLA3"
TOKEN_V3_PAYLOAD_LEN = 28
TOKEN_V3_TOTAL_LEN = 92
ACCOUNT_TAG_PREFIX = b"DosisLab-Account-v3|"
TIER_CODE_BY_PLAN = {"BASICO": 1, "PRO": 2}

TIER_BASICO_S5 = 1
TIER_PRO_S18 = 2

TIER_NAMES = {
    TIER_BASICO_S5: ("BASICO", "Plan Básico (S/ 5)", "DLB5"),
    TIER_PRO_S18: ("PRO", "Plan Pro Completo (S/ 18)", "DLP18"),
}


def derive_device_code_from_android_id(raw_android_id: str) -> str:
    """Replica exactamente el algoritmo de Android para convertir ANDROID_ID en DL-XXXX-XXXX."""
    clean = raw_android_id.strip().lower()
    if not clean:
        clean = "unknown_android_device"
    digest = hmac.new(DEVICE_HMAC_SECRET, clean.encode("utf-8"), hashlib.sha256).digest()
    val35 = int.from_bytes(digest[:5], "big") >> 5
    indices = [(val35 >> (5 * (6 - k))) & 0x1F for k in range(7)]
    checksum = sum((k + 1) * indices[k] for k in range(7)) % 32
    indices.append(checksum)
    chars = "".join(ALPHABET[i] for i in indices)
    return f"DL-{chars[:4]}-{chars[4:]}"


def parse_and_validate_device_code(device_code: str) -> tuple[str, bytes]:
    """Valida formato y dígito verificador de DL-XXXX-XXXX y retorna (código_canónico, 5_bytes)."""
    cleaned = (
        device_code.strip()
        .upper()
        .replace("-", "")
        .replace(" ", "")
        .replace("_", "")
    )
    if cleaned.startswith("DL") and len(cleaned) == 10:
        cleaned = cleaned[2:]
    if len(cleaned) != 8:
        raise ValueError(
            f"El ID '{device_code}' debe tener 8 caracteres útiles (ejemplo: DL-8K4M-29PR)."
        )
    indices: list[int] = []
    for ch in cleaned:
        pos = ALPHABET.find(ch)
        if pos < 0:
            raise ValueError(
                f"Carácter inválido '{ch}' en ID '{device_code}'. Nota: no se usan 0, O, 1 ni I."
            )
        indices.append(pos)

    expected_check = sum((k + 1) * indices[k] for k in range(7)) % 32
    if indices[7] != expected_check:
        expected_char = ALPHABET[expected_check]
        raise ValueError(
            f"Error de escritura en el ID '{device_code}': dígito verificador no coincide "
            f"(¿quisiste escribir DL-{cleaned[:4]}-{cleaned[4:7]}{expected_char}?)."
        )

    tag40 = 0
    for idx in indices:
        tag40 = (tag40 << 5) | idx
    canonical = f"DL-{cleaned[:4]}-{cleaned[4:]}"
    return canonical, tag40.to_bytes(5, "big")


def _public_b64_of(priv: ec.EllipticCurvePrivateKey) -> str:
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(pub_der).decode("ascii")


def load_private_key_from_env_or_file() -> ec.EllipticCurvePrivateKey:
    """Carga la llave privada SIN crear nada: secreto de CI o .keys/ local.

    Orden: variable DOSISLAB_ECDSA_PRIVATE_KEY_PEM (GitHub Actions secret) y luego
    .keys/dosislab_ecdsa_private.pem. Falla si ninguna existe (nunca genera llaves nuevas).
    """
    pem_env = os.environ.get(PRIVATE_KEY_ENV, "").strip()
    if pem_env:
        pem_bytes = pem_env.replace("\\n", "\n").encode("utf-8")
    elif PRIVATE_KEY_PATH.exists():
        pem_bytes = PRIVATE_KEY_PATH.read_bytes()
    else:
        raise RuntimeError(
            f"No hay llave privada: define {PRIVATE_KEY_ENV} o crea {PRIVATE_KEY_PATH}."
        )
    priv = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(priv, ec.EllipticCurvePrivateKey):
        raise RuntimeError("La llave privada no es ECDSA.")
    return priv


def ensure_or_load_keys() -> tuple[ec.EllipticCurvePrivateKey, str]:
    """Carga el par ECDSA P-256 desde .keys/ o lo crea en la primera ejecución."""
    if os.environ.get(PRIVATE_KEY_ENV, "").strip():
        priv = load_private_key_from_env_or_file()
        return priv, _public_b64_of(priv)
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    if PRIVATE_KEY_PATH.exists():
        priv = serialization.load_pem_private_key(
            PRIVATE_KEY_PATH.read_bytes(), password=None
        )
        assert isinstance(priv, ec.EllipticCurvePrivateKey)
    else:
        priv = ec.generate_private_key(ec.SECP256R1())
        pem_bytes = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        PRIVATE_KEY_PATH.write_bytes(pem_bytes)

    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(pub_der).decode("ascii")
    PUBLIC_KEY_B64_PATH.write_text(pub_b64 + "\n", encoding="utf-8")
    return priv, pub_b64


def generate_activation_code(
    priv_key: ec.EllipticCurvePrivateKey,
    device_code: str,
    tier_code: int,
    duration_minutes: int,
    issued_epoch_sec: int | None = None,
) -> dict[str, Any]:
    if tier_code not in TIER_NAMES:
        raise ValueError(f"Plan inválido: {tier_code}")
    if duration_minutes <= 0 or duration_minutes > 5_256_000:
        raise ValueError("La duración debe estar entre 1 minuto y 10 años.")

    canonical_device, device_tag_5b = parse_and_validate_device_code(device_code)
    now_sec = int(issued_epoch_sec if issued_epoch_sec is not None else time.time())
    issued_min = now_sec // 60
    expires_min = issued_min + duration_minutes

    payload_16b = struct.pack(
        ">BB5sIIB",
        TOKEN_VERSION,
        tier_code,
        device_tag_5b,
        issued_min,
        duration_minutes,
        0,
    )
    assert len(payload_16b) == 16

    der_sig = priv_key.sign(payload_16b, ec.ECDSA(hashes.SHA256()))
    r_int, s_int = decode_dss_signature(der_sig)
    sig_64b = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")
    raw_80b = payload_16b + sig_64b
    assert len(raw_80b) == 80

    b64_token = base64.urlsafe_b64encode(raw_80b).decode("ascii").rstrip("=")
    short_code, plan_label, prefix = TIER_NAMES[tier_code]
    activation_code = f"{prefix}.{b64_token}"

    issued_dt = datetime.fromtimestamp(issued_min * 60, tz=timezone.utc).astimezone()
    expires_dt = datetime.fromtimestamp(expires_min * 60, tz=timezone.utc).astimezone()

    return {
        "activation_code": activation_code,
        "device_id": canonical_device,
        "plan_code": short_code,
        "plan_label": plan_label,
        "tier_id": tier_code,
        "duration_minutes": duration_minutes,
        "duration_days": round(duration_minutes / 1440.0, 2),
        "issued_at_iso": issued_dt.isoformat(timespec="minutes"),
        "expires_at_iso": expires_dt.isoformat(timespec="minutes"),
        "expires_epoch_ms": expires_min * 60 * 1000,
    }


def verify_activation_code(
    pub_key_b64: str,
    activation_code: str,
    expected_device_code: str,
) -> dict[str, Any]:
    """Verificación equivalente 1:1 a la que ejecuta la app Android sin conexión."""
    canonical_device, expected_tag_5b = parse_and_validate_device_code(expected_device_code)
    cleaned = "".join(activation_code.split())
    if "." in cleaned:
        _, cleaned = cleaned.split(".", 1)

    pad = "=" * ((4 - len(cleaned) % 4) % 4)
    raw = base64.urlsafe_b64decode(cleaned + pad)
    if len(raw) != 80:
        raise ValueError(f"Longitud de código inválida ({len(raw)} bytes != 80).")

    payload_16b = raw[:16]
    sig_64b = raw[16:]
    version, tier_code, device_tag_5b, issued_min, duration_min, _ = struct.unpack(
        ">BB5sIIB", payload_16b
    )
    if version != TOKEN_VERSION:
        raise ValueError(f"Versión de código no soportada: {version}")
    if tier_code not in TIER_NAMES:
        raise ValueError(f"Nivel de licencia desconocido: {tier_code}")

    pub_der = base64.b64decode(pub_key_b64)
    pub_key = serialization.load_der_public_key(pub_der)
    assert isinstance(pub_key, ec.EllipticCurvePublicKey)

    r_int = int.from_bytes(sig_64b[:32], "big")
    s_int = int.from_bytes(sig_64b[32:], "big")
    der_sig = encode_dss_signature(r_int, s_int)
    try:
        pub_key.verify(der_sig, payload_16b, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise ValueError("Firma criptográfica inválida o código adulterado.") from exc

    if device_tag_5b != expected_tag_5b:
        raise ValueError(
            f"Este código pertenece a otro teléfono y no es válido para {canonical_device}."
        )

    short_code, plan_label, _ = TIER_NAMES[tier_code]
    return {
        "valid": True,
        "device_id": canonical_device,
        "plan_code": short_code,
        "plan_label": plan_label,
        "issued_epoch_ms": issued_min * 60 * 1000,
        "expires_epoch_ms": (issued_min + duration_min) * 60 * 1000,
        "duration_minutes": duration_min,
    }


def normalize_account_id(account_id: str) -> str:
    clean = account_id.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._@+\-]{2,119}", clean):
        raise ValueError(
            "account_id inválido: use correo o usuario (a-z, 0-9, . _ @ + -), 3 a 120 caracteres."
        )
    return clean


def account_tag(account_id: str) -> bytes:
    """8 primeros bytes de SHA-256('DosisLab-Account-v3|' + account_id normalizado)."""
    return hashlib.sha256(ACCOUNT_TAG_PREFIX + normalize_account_id(account_id).encode("utf-8")).digest()[:8]


def build_v3_payload(
    account_id: str,
    device_code: str,
    plan: str,
    device_epoch: int,
    issued_min: int,
    duration_min: int,
    grace_days: int,
) -> bytes:
    if plan not in TIER_CODE_BY_PLAN:
        raise ValueError(f"Plan inválido: {plan}")
    if not (0 < duration_min <= 5_256_000):
        raise ValueError("La duración debe estar entre 1 minuto y 10 años.")
    if not (1 <= device_epoch <= 0xFFFFFFFF) or not (0 <= grace_days <= 255):
        raise ValueError("device_epoch o offline_grace_days fuera de rango.")
    _, device_tag = parse_and_validate_device_code(device_code)
    payload = struct.pack(
        ">BB8s5sIIIB",
        TOKEN_V3_VERSION,
        TIER_CODE_BY_PLAN[plan],
        account_tag(account_id),
        device_tag,
        device_epoch,
        issued_min,
        duration_min,
        grace_days,
    )
    assert len(payload) == TOKEN_V3_PAYLOAD_LEN
    return payload


def sign_p1363(priv_key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    r_int, s_int = decode_dss_signature(priv_key.sign(message, ec.ECDSA(hashes.SHA256())))
    return r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")


def verify_p1363(pub_key_b64: str, message: bytes, sig64: bytes) -> bool:
    if len(sig64) != 64:
        return False
    pub = serialization.load_der_public_key(base64.b64decode(pub_key_b64))
    assert isinstance(pub, ec.EllipticCurvePublicKey)
    der = encode_dss_signature(int.from_bytes(sig64[:32], "big"), int.from_bytes(sig64[32:], "big"))
    try:
        pub.verify(der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def generate_account_lease_token(
    priv_key: ec.EllipticCurvePrivateKey,
    account_id: str,
    device_code: str,
    plan: str,
    device_epoch: int,
    issued_min: int,
    duration_min: int,
    grace_days: int = 7,
) -> str:
    """DLA3.<base64url(payload28 || firma P1363 64B)> (92 bytes crudos)."""
    payload = build_v3_payload(
        account_id, device_code, plan, device_epoch, issued_min, duration_min, grace_days
    )
    raw = payload + sign_p1363(priv_key, payload)
    assert len(raw) == TOKEN_V3_TOTAL_LEN
    return f"{TOKEN_V3_PREFIX}." + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def verify_account_lease_token(
    pub_key_b64: str, token: str, expected_device_code: str, expected_account_id: str | None = None
) -> dict[str, Any]:
    canonical_device, device_tag = parse_and_validate_device_code(expected_device_code)
    compact = "".join(token.split())
    prefix, _, b64 = compact.partition(".")
    if prefix != TOKEN_V3_PREFIX:
        raise ValueError("El token no es DLA3.")
    raw = base64.urlsafe_b64decode(b64 + "=" * ((4 - len(b64) % 4) % 4))
    if len(raw) != TOKEN_V3_TOTAL_LEN:
        raise ValueError(f"Longitud DLA3 inválida ({len(raw)} != {TOKEN_V3_TOTAL_LEN}).")
    payload, sig = raw[:TOKEN_V3_PAYLOAD_LEN], raw[TOKEN_V3_PAYLOAD_LEN:]
    if not verify_p1363(pub_key_b64, payload, sig):
        raise ValueError("Firma criptográfica DLA3 inválida.")
    ver, tier, acc_tag, dev_tag, epoch, issued_min, duration_min, grace = struct.unpack(
        ">BB8s5sIIIB", payload
    )
    if ver != TOKEN_V3_VERSION:
        raise ValueError(f"Versión DLA3 no soportada: {ver}")
    if dev_tag != device_tag:
        raise ValueError(f"El token pertenece a otro teléfono (no es de {canonical_device}).")
    if expected_account_id is not None and acc_tag != account_tag(expected_account_id):
        raise ValueError("El token pertenece a otra cuenta.")
    return {
        "valid": True,
        "plan_code": "PRO" if tier == 2 else "BASICO",
        "device_id": canonical_device,
        "device_epoch": epoch,
        "issued_epoch_ms": issued_min * 60_000,
        "expires_epoch_ms": (issued_min + duration_min) * 60_000,
        "offline_grace_days": grace,
    }


def record_in_ledger(entry: dict[str, Any], buyer_note: str = "") -> None:
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    row = {**entry, "buyer_note": buyer_note}
    with LEDGER_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def run_interactive() -> None:
    priv_key, pub_b64 = ensure_or_load_keys()
    print("=" * 68)
    print("  GENERADOR DE LICENCIAS DOSISLAB v2.0 (Básico S/ 5 · Pro S/ 18)")
    print("=" * 68)
    device_in = input("\n1) Ingresa el ID del Dispositivo del cliente (ej. DL-8K4M-29PR): ").strip()
    canonical_dev, _ = parse_and_validate_device_code(device_in)

    print("\n2) Elige el Plan a activar:")
    print("   [1] Plan BÁSICO (S/ 5)  — Vademécum, Enfermedades 1ra/2da línea, Calc Pediátrica")
    print("   [2] Plan PRO COMPLETO (S/ 18) — Todo Libre, Pacientes/Choques y Flashcards Infinitas")
    plan_choice = input("   Opción (1 o 2) [2]: ").strip() or "2"
    tier = TIER_BASICO_S5 if plan_choice == "1" else TIER_PRO_S18

    print("\n3) Elige la duración de la cuenta:")
    print("   [1] 7 días (Prueba semanal)")
    print("   [2] 30 días (1 mes estándar)")
    print("   [3] 90 días (3 meses)")
    print("   [4] 180 días (6 meses / Semestre)")
    print("   [5] 365 días (1 año completo)")
    print("   [6] Personalizado (ingresar días u horas exactas)")
    dur_choice = input("   Opción [2]: ").strip() or "2"
    preset_days = {"1": 7, "2": 30, "3": 90, "4": 180, "5": 365}
    if dur_choice in preset_days:
        duration_min = preset_days[dur_choice] * 1440
    else:
        raw_custom = input("   Escribe ej. '15d' para días o '12h' para horas: ").strip().lower()
        if raw_custom.endswith("h"):
            duration_min = int(float(raw_custom[:-1]) * 60)
        elif raw_custom.endswith("m"):
            duration_min = int(raw_custom[:-1])
        else:
            duration_min = int(float(raw_custom.rstrip("d")) * 1440)

    note = input("\n4) Nota opcional (nombre/celular/Yape del cliente): ").strip()
    result = generate_activation_code(priv_key, canonical_dev, tier, duration_min)
    verify_activation_code(pub_b64, result["activation_code"], canonical_dev)
    record_in_ledger(result, buyer_note=note)

    print("\n" + "=" * 68)
    print(f"  PLAN ACTIVADO : {result['plan_label']}")
    print(f"  DISPOSITIVO   : {result['device_id']}")
    print(f"  VENCE EL      : {result['expires_at_iso']} ({result['duration_days']} días)")
    print("-" * 68)
    print("  CÓDIGO PARA ENVIAR AL CLIENTE (copiar todo):")
    print(f"\n  {result['activation_code']}\n")
    print("=" * 68)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generador de Licencias DosisLab v2.0")
    parser.add_argument("--init-keys", action="store_true", help="Inicializa par de llaves ECDSA y muestra la llave pública")
    parser.add_argument("--print-public-key", action="store_true", help="Imprime la llave pública Base64 para Android")
    parser.add_argument("--derive-from-android-id", type=str, help="Convierte un ANDROID_ID hex en código DL-XXXX-XXXX")
    parser.add_argument("--device", type=str, help="ID del dispositivo (ej. DL-8K4M-29PR)")
    parser.add_argument("--plan", choices=["BASICO", "PRO"], help="Nivel de licencia: BASICO (S/ 5) o PRO (S/ 18)")
    parser.add_argument("--days", type=float, default=0.0, help="Duración en días (ej. 30)")
    parser.add_argument("--hours", type=float, default=0.0, help="Duración adicional en horas (ej. 24)")
    parser.add_argument("--minutes", type=int, default=0, help="Duración adicional en minutos")
    parser.add_argument("--note", type=str, default="", help="Nota de registro (cliente/Yape)")
    parser.add_argument("--verify", type=str, help="Verifica un código contra --device")
    parser.add_argument("--verify-v3", type=str, help="Verifica un token de cuenta DLA3 contra --device (y --account opcional)")
    parser.add_argument("--account", type=str, help="account_id para --verify-v3")
    args = parser.parse_args()

    priv_key, pub_b64 = ensure_or_load_keys()

    if args.init_keys or args.print_public_key:
        sample_dev = derive_device_code_from_android_id("9774d56d682e549c")
        sample_basico = generate_activation_code(priv_key, sample_dev, TIER_BASICO_S5, 30 * 1440, issued_epoch_sec=1795536000)
        sample_pro = generate_activation_code(priv_key, sample_dev, TIER_PRO_S18, 30 * 1440, issued_epoch_sec=1795536000)
        verify_activation_code(pub_b64, sample_basico["activation_code"], sample_dev)
        verify_activation_code(pub_b64, sample_pro["activation_code"], sample_dev)
        print(
            json.dumps(
                {
                    "public_key_x509_b64": pub_b64,
                    "sample_android_id": "9774d56d682e549c",
                    "sample_device_code": sample_dev,
                    "sample_basico_token": sample_basico["activation_code"],
                    "sample_pro_token": sample_pro["activation_code"],
                },
                indent=2,
            )
        )
        return

    if args.derive_from_android_id:
        print(derive_device_code_from_android_id(args.derive_from_android_id))
        return

    if args.verify_v3:
        if not args.device:
            parser.error("--verify-v3 requiere --device DL-XXXX-XXXX")
        print(json.dumps(verify_account_lease_token(pub_b64, args.verify_v3, args.device, args.account), indent=2))
        return

    if args.verify:
        if not args.device:
            parser.error("--verify requiere --device DL-XXXX-XXXX")
        res = verify_activation_code(pub_b64, args.verify, args.device)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return

    if args.device and args.plan:
        total_min = int(round(args.days * 1440 + args.hours * 60 + args.minutes))
        if total_min <= 0:
            total_min = 30 * 1440
        tier = TIER_BASICO_S5 if args.plan == "BASICO" else TIER_PRO_S18
        res = generate_activation_code(priv_key, args.device, tier, total_min)
        verify_activation_code(pub_b64, res["activation_code"], args.device)
        record_in_ledger(res, buyer_note=args.note)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return

    run_interactive()


if __name__ == "__main__":
    main()
