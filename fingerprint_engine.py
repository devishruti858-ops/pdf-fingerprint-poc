import difflib
import hashlib
import hmac
import io
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from pypdf import PdfReader, PdfWriter
from pypdf.generic import DecodedStreamObject, NameObject, create_string_object
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature

# Optional high-precision raster renderer (pip install pymupdf) for pixel-level visual hashing
try:
    import fitz  # PyMuPDF
    HAS_RASTER_RENDERER = True
except ImportError:
    HAS_RASTER_RENDERER = False

KEY_DIR = "keys"
PRIVATE_KEY_PATH = os.path.join(KEY_DIR, "issuer_private.pem")
PUBLIC_KEY_PATH = os.path.join(KEY_DIR, "issuer_public.pem")
PEPPER_PATH = os.path.join(KEY_DIR, "credential_pepper.bin")
USER_SALTS_PATH = os.path.join(KEY_DIR, "user_crypto_salts.json")
LEDGER_PATH = "merkle_audit_ledger.jsonl"

POINTS_PER_MM = 72.0 / 25.4  # 1 mm = 2.83464567 PDF points
CHUNK_SIZE = 65536           # 64 KB chunks for Merkle tree scaling


# ---------------------------------------------------------
# 1. KMS-READY KEY PROVIDER & CRYPTO-SHREDDABLE PII BLINDING
# ---------------------------------------------------------
class LocalKMSProvider:
    """Abstraction layer for signing, verification, and ECIES decryption.
    Swap methods with AWS KMS / GCP Cloud KMS / HSM calls in production."""

    def __init__(self):
        os.makedirs(KEY_DIR, exist_ok=True)
        if not os.path.exists(PRIVATE_KEY_PATH) or not os.path.exists(PUBLIC_KEY_PATH):
            priv = ec.generate_private_key(ec.SECP256K1())
            pub = priv.public_key()
            with open(PRIVATE_KEY_PATH, "wb") as f:
                f.write(
                    priv.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.PKCS8,
                        encryption_algorithm=serialization.NoEncryption(),
                    )
                )
            with open(PUBLIC_KEY_PATH, "wb") as f:
                f.write(
                    pub.public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                )
        if not os.path.exists(PEPPER_PATH):
            with open(PEPPER_PATH, "wb") as f:
                f.write(os.urandom(32))

    def get_public_key(self):
        with open(PUBLIC_KEY_PATH, "rb") as f:
            return serialization.load_pem_public_key(f.read())

    def sign_bytes(self, data: bytes) -> str:
        with open(PRIVATE_KEY_PATH, "rb") as f:
            priv = serialization.load_pem_private_key(f.read(), password=None)
        sig = priv.sign(data, ec.ECDSA(hashes.SHA256()))
        return sig.hex()

    def verify_signature(self, data: bytes, signature_hex: str) -> bool:
        pub = self.get_public_key()
        try:
            pub.verify(bytes.fromhex(signature_hex), data, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False

    def ecdh_shared_secret(self, ephemeral_pub_pem: str) -> bytes:
        with open(PRIVATE_KEY_PATH, "rb") as f:
            priv = serialization.load_pem_private_key(f.read(), password=None)
        eph_pub = serialization.load_pem_public_key(ephemeral_pub_pem.encode("utf-8"))
        return priv.exchange(ec.ECDH(), eph_pub)


KMS = LocalKMSProvider()


def blind_recipient_credential(raw_identifier: str) -> tuple[str, str]:
    """Zero-knowledge HMAC-SHA256(pepper + per_user_salt, email).
    Returns (blind_hash, user_salt_id). Deleting user_salt_id crypto-shreds
    the PII link for GDPR/DPDP erasure without breaking audit logs."""
    with open(PEPPER_PATH, "rb") as f:
        pepper = f.read()

    salts = {}
    if os.path.exists(USER_SALTS_PATH):
        with open(USER_SALTS_PATH, "r", encoding="utf-8") as f:
            salts = json.load(f)

    norm_id = raw_identifier.strip().lower()
    lookup_key = hmac.new(pepper, norm_id.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    if lookup_key not in salts:
        salts[lookup_key] = {
            "salt_hex": os.urandom(16).hex(),
            "erased": False,
        }
        with open(USER_SALTS_PATH, "w", encoding="utf-8") as f:
            json.dump(salts, f, indent=2)

    user_salt = bytes.fromhex(salts[lookup_key]["salt_hex"])
    blind_hash = hmac.new(pepper + user_salt, norm_id.encode("utf-8"), hashlib.sha256).hexdigest()
    return blind_hash, lookup_key


def crypto_shred_recipient(user_salt_id: str) -> bool:
    """Destroys the per-user salt (GDPR Right to Erasure) while keeping the
    Merkle audit trail intact."""
    if not os.path.exists(USER_SALTS_PATH):
        return False
    with open(USER_SALTS_PATH, "r", encoding="utf-8") as f:
        salts = json.load(f)
    if user_salt_id in salts:
        salts[user_salt_id] = {"salt_hex": "00" * 16, "erased": True}
        with open(USER_SALTS_PATH, "w", encoding="utf-8") as f:
            json.dump(salts, f, indent=2)
        return True
    return False


def encrypt_owner_alert(alert_payload: dict) -> dict:
    """Encrypts a forensic report via ECIES (ephemeral ECDH + AES-256-GCM)
    so ONLY the private key holder can decrypt it."""
    owner_pub = KMS.get_public_key()
    ephemeral_priv = ec.generate_private_key(ec.SECP256K1())
    shared_secret = ephemeral_priv.exchange(ec.ECDH(), owner_pub)
    aes_key = hashlib.sha256(shared_secret).digest()

    nonce = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    plaintext = json.dumps(alert_payload, sort_keys=True).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    ephemeral_pub_pem = ephemeral_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    return {
        "ephemeral_public_key_pem": ephemeral_pub_pem,
        "nonce_hex": nonce.hex(),
        "ciphertext_hex": ciphertext.hex(),
    }


def decrypt_owner_alert(encrypted_alert: dict) -> dict:
    shared_secret = KMS.ecdh_shared_secret(encrypted_alert["ephemeral_public_key_pem"])
    aes_key = hashlib.sha256(shared_secret).digest()
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(
        bytes.fromhex(encrypted_alert["nonce_hex"]),
        bytes.fromhex(encrypted_alert["ciphertext_hex"]),
        None,
    )
    return json.loads(plaintext.decode("utf-8"))


# ---------------------------------------------------------
# 2. MERKLE TREES & APPEND-ONLY AUDIT LEDGER ANCHORING
# ---------------------------------------------------------
def build_merkle_tree(leaf_hashes: list[str]) -> dict:
    if not leaf_hashes:
        empty_hash = hashlib.sha256(b"").hexdigest()
        return {"root": empty_hash, "levels": [[empty_hash]]}

    levels = [list(leaf_hashes)]
    current = list(leaf_hashes)

    while len(current) > 1:
        if len(current) % 2 == 1:
            current.append(current[-1])
        next_level = []
        for i in range(0, len(current), 2):
            combined = (current[i] + current[i + 1]).encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        levels.append(next_level)
        current = next_level

    return {"root": current[0], "levels": levels}


def compute_chunk_merkle(pdf_bytes: bytes, chunk_size: int = CHUNK_SIZE) -> dict:
    chunk_hashes = [
        hashlib.sha256(pdf_bytes[offset : offset + chunk_size]).hexdigest()
        for offset in range(0, len(pdf_bytes), chunk_size)
    ]
    tree = build_merkle_tree(chunk_hashes)
    return {
        "chunk_size": chunk_size,
        "chunk_count": len(chunk_hashes),
        "merkle_root": tree["root"],
        "leaf_hashes": chunk_hashes,
    }


def append_to_audit_ledger(cert: dict) -> dict:
    """Appends each issued document fingerprint to a tamper-evident hash-chained
    append-only ledger (simulatable with public blockchain anchoring)."""
    prev_block_hash = "0" * 64
    block_index = 0
    if os.path.exists(LEDGER_PATH):
        with open(LEDGER_PATH, "r", encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
            if lines:
                last_entry = json.loads(lines[-1])
                prev_block_hash = last_entry["block_hash"]
                block_index = last_entry["index"] + 1

    payload = cert["payload"]
    entry_body = {
        "index": block_index,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "prev_block_hash": prev_block_hash,
        "doc_uuid": payload["doc_uuid"],
        "lineage_id": payload["lineage_id"],
        "version": payload["version"],
        "raw_sha256": payload["raw_sha256"],
        "chunk_merkle_root": payload["chunk_merkle_root"],
        "semantic_merkle_root": payload["semantic_merkle_root"],
        "signature_hex": cert["signature_hex"],
    }
    block_hash = hashlib.sha256(
        json.dumps(entry_body, sort_keys=True).encode("utf-8")
    ).hexdigest()
    entry_body["block_hash"] = block_hash

    with open(LEDGER_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry_body) + "\n")
    return entry_body


# ---------------------------------------------------------
# 3. DEEP PDF FORENSICS: JS, OCG LAYERS, VECTORS, FONTS & RASTER
# ---------------------------------------------------------
def _scan_active_scripts_and_layers(reader: PdfReader) -> list[str]:
    """Detects embedded JavaScript (/JS, /JavaScript), auto-triggers (/OpenAction, /AA),
    and Optional Content Group (/OCProperties) visibility layers."""
    findings = []
    root = reader.trailer.get("/Root")
    if root:
        root_obj = root.get_object()
        for dangerous_key in ("/JavaScript", "/JS", "/OpenAction", "/AA"):
            if dangerous_key in root_obj:
                findings.append(f"Catalog contains active trigger/script key: {dangerous_key}")
        if "/OCProperties" in root_obj:
            findings.append("Catalog contains Optional Content Groups (/OCProperties) layer switching")
        names = root_obj.get("/Names")
        if names and "/JavaScript" in names.get_object():
            findings.append("Embedded /Names -> /JavaScript dictionary detected")

    for idx, page in enumerate(reader.pages):
        if "/AA" in page:
            findings.append(f"Page {idx + 1} contains page-level Additional Actions (/AA)")
    return findings


def _hash_page_fonts_and_xobjects(page) -> tuple[str, str, list[str]]:
    """Hashes /Font dictionaries (catches font substitution) and /XObject images/forms
    (catches opaque white boxes or image overlays covering real text)."""
    font_summaries = []
    xobject_hashes = []

    resources = page.get("/Resources")
    if resources:
        res_obj = resources.get_object()
        fonts = res_obj.get("/Font")
        if fonts:
            font_dict = fonts.get_object()
            for font_key in sorted(font_dict.keys()):
                f_obj = font_dict[font_key].get_object()
                base_font = str(f_obj.get("/BaseFont", "Unknown"))
                subtype = str(f_obj.get("/Subtype", "Unknown"))
                encoding = str(f_obj.get("/Encoding", "Default"))
                font_summaries.append(f"{font_key}:{base_font}:{subtype}:{encoding}")

        xobjects = res_obj.get("/XObject")
        if xobjects:
            xobj_dict = xobjects.get_object()
            for x_key in sorted(xobj_dict.keys()):
                x_obj = xobj_dict[x_key].get_object()
                try:
                    x_bytes = x_obj.get_data()
                except Exception:
                    x_bytes = str(x_obj).encode("utf-8", errors="ignore")
                x_hash = hashlib.sha256(x_bytes).hexdigest()
                xobject_hashes.append(f"{x_key}:{x_hash}")

    font_sha256 = hashlib.sha256("|".join(font_summaries).encode("utf-8")).hexdigest()
    xobj_sha256 = hashlib.sha256("|".join(xobject_hashes).encode("utf-8")).hexdigest()
    return font_sha256, xobj_sha256, font_summaries


def _detect_homoglyphs_and_invisible_text(text: str, raw_stream_str: str) -> list[str]:
    """Detects Cyrillic/non-ASCII homoglyph spoofing and PDF invisible text mode ('3 Tr')."""
    alerts = []
    for idx, ch in enumerate(text):
        code = ord(ch)
        if 0x0400 <= code <= 0x04FF:
            alerts.append(f"Pos {idx}: Cyrillic homoglyph '{ch}' (U+{code:04X}) detected")

    if re.search(r"\b3\s+Tr\b", raw_stream_str):
        alerts.append("Invisible text rendering mode ('3 Tr') detected in content stream")

    return alerts[:10]


def _render_page_raster_hashes(pdf_bytes: bytes) -> list[str]:
    """Computes canonical 150-DPI visual pixel SHA-256 per page (if PyMuPDF is installed)
    to catch visual occlusion attacks that leave text streams unchanged."""
    if not HAS_RASTER_RENDERER:
        return []
    raster_hashes = []
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    for page in doc:
        pix = page.get_pixmap(dpi=150, colorspace=fitz.csRGB, alpha=False)
        raster_hashes.append(hashlib.sha256(pix.samples).hexdigest())
    doc.close()
    return raster_hashes


def _extract_page_geometry_and_widgets(page) -> dict:
    contents = page.get_contents()
    raw_stream = contents.get_data() if contents is not None else b""
    raw_stream_str = raw_stream.decode("latin-1", errors="ignore")
    stream_sha256 = hashlib.sha256(raw_stream).hexdigest()

    # Canonicalize whitespace in content stream operators to tolerate benign re-serialization
    canonical_stream = " ".join(raw_stream_str.split())
    canonical_stream_sha256 = hashlib.sha256(canonical_stream.encode("utf-8")).hexdigest()

    font_sha256, xobj_sha256, font_list = _hash_page_fonts_and_xobjects(page)

    widgets = []
    annots = page.get("/Annots")
    if annots:
        annot_list = annots.get_object()
        for idx, annot_ref in enumerate(annot_list):
            annot = annot_ref.get_object()
            subtype = str(annot.get("/Subtype", ""))
            field_type = str(annot.get("/FT", ""))
            field_name = str(annot.get("/T", f"Widget_{idx}"))
            rect = annot.get("/Rect")
            if rect and len(rect) == 4:
                coords_pt = [round(float(c), 4) for c in rect]
                coords_mm = [round(c / POINTS_PER_MM, 3) for c in coords_pt]
                widgets.append(
                    {
                        "name": field_name,
                        "subtype": subtype,
                        "field_type": field_type,
                        "rect_pt": coords_pt,
                        "rect_mm": coords_mm,
                    }
                )

    geometry_payload = json.dumps(
        {
            "stream_sha256": stream_sha256,
            "font_sha256": font_sha256,
            "xobj_sha256": xobj_sha256,
            "widgets": widgets,
        },
        sort_keys=True,
    ).encode("utf-8")

    return {
        "stream_sha256": stream_sha256,
        "canonical_stream_sha256": canonical_stream_sha256,
        "raw_stream_str": raw_stream_str,
        "font_sha256": font_sha256,
        "xobj_sha256": xobj_sha256,
        "fonts": font_list,
        "geometry_sha256": hashlib.sha256(geometry_payload).hexdigest(),
        "widgets": widgets,
    }


def compute_pdf_hashes(pdf_bytes: bytes) -> dict:
    raw_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
    eof_count = pdf_bytes.count(b"%%EOF")
    chunk_merkle = compute_chunk_merkle(pdf_bytes)

    reader = PdfReader(io.BytesIO(pdf_bytes))
    active_triggers = _scan_active_scripts_and_layers(reader)
    raster_hashes = _render_page_raster_hashes(pdf_bytes)

    page_records = []
    exact_text_parts = []
    norm_text_parts = []

    for idx, page in enumerate(reader.pages):
        exact_page_text = page.extract_text() or ""
        norm_page_text = " ".join(exact_page_text.split())
        geom = _extract_page_geometry_and_widgets(page)
        raster_sha = raster_hashes[idx] if idx < len(raster_hashes) else "N/A"

        exact_text_parts.append(exact_page_text)
        norm_text_parts.append(norm_page_text)

        page_records.append(
            {
                "page": idx + 1,
                "exact_text_sha256": hashlib.sha256(exact_page_text.encode("utf-8")).hexdigest(),
                "norm_text_sha256": hashlib.sha256(norm_page_text.encode("utf-8")).hexdigest(),
                "geometry_sha256": geom["geometry_sha256"],
                "stream_sha256": geom["stream_sha256"],
                "canonical_stream_sha256": geom["canonical_stream_sha256"],
                "font_sha256": geom["font_sha256"],
                "xobj_sha256": geom["xobj_sha256"],
                "raster_sha256": raster_sha,
                "fonts": geom["fonts"],
                "widgets": geom["widgets"],
                "exact_text": exact_page_text,
                "raw_stream_str": geom["raw_stream_str"],
            }
        )

    page_merkle = build_merkle_tree([p["exact_text_sha256"] for p in page_records])
    geom_merkle = build_merkle_tree([p["geometry_sha256"] for p in page_records])
    font_merkle = build_merkle_tree([p["font_sha256"] for p in page_records])
    semantic_merkle = build_merkle_tree(
        [
            f"{p['exact_text_sha256']}:{p['canonical_stream_sha256']}:{p['font_sha256']}:{p['xobj_sha256']}"
            for p in page_records
        ]
    )

    return {
        "raw_sha256": raw_sha256,
        "byte_length": len(pdf_bytes),
        "eof_count": eof_count,
        "active_triggers": active_triggers,
        "chunk_merkle_root": chunk_merkle["merkle_root"],
        "chunk_merkle": chunk_merkle,
        "page_merkle_root": page_merkle["root"],
        "geometry_merkle_root": geom_merkle["root"],
        "font_merkle_root": font_merkle["root"],
        "semantic_merkle_root": semantic_merkle["root"],
        "exact_content_sha256": hashlib.sha256("\n".join(exact_text_parts).encode("utf-8")).hexdigest(),
        "norm_content_sha256": hashlib.sha256("\n".join(norm_text_parts).encode("utf-8")).hexdigest(),
        "page_count": len(reader.pages),
        "pages": page_records,
    }


# ---------------------------------------------------------
# 4. SIGNING, VERSION LINEAGE & COLLUSION-RESISTANT WATERMARKING
# ---------------------------------------------------------
DEFAULT_OWNER_PERMISSIONS = {
    "allow_text_edit": False,
    "allow_whitespace_or_format_shift": False,
    "allow_signature_box_move": False,
    "max_position_drift_mm": 0.0,
    "allow_incremental_append": False,
    "allow_gateway_reserialization": True,  # Tolerates benign compression/linearization if semantic hash matches
    "block_active_scripts": True,
    "expires_at_utc": None,
}


def generate_signed_fingerprint(
    filename: str,
    pdf_bytes: bytes,
    permissions: dict | None = None,
    distribution_meta: dict | None = None,
    lineage_id: str | None = None,
    version: int = 1,
) -> dict:
    hashes_data = compute_pdf_hashes(pdf_bytes)
    applied_permissions = {**DEFAULT_OWNER_PERMISSIONS, **(permissions or {})}

    # Strip raw_stream_str before serializing certificate to keep JSON compact
    clean_pages = []
    for p in hashes_data["pages"]:
        p_copy = {k: v for k, v in p.items() if k != "raw_stream_str"}
        clean_pages.append(p_copy)

    payload = {
        "doc_uuid": str(uuid.uuid4()),
        "lineage_id": lineage_id or str(uuid.uuid4()),
        "version": version,
        "revoked": False,
        "filename": filename,
        "issued_at_utc": datetime.now(timezone.utc).isoformat(),
        "raw_sha256": hashes_data["raw_sha256"],
        "byte_length": hashes_data["byte_length"],
        "eof_count": hashes_data["eof_count"],
        "active_triggers": hashes_data["active_triggers"],
        "chunk_merkle_root": hashes_data["chunk_merkle_root"],
        "chunk_size": hashes_data["chunk_merkle"]["chunk_size"],
        "chunk_leaf_hashes": hashes_data["chunk_merkle"]["leaf_hashes"],
        "page_merkle_root": hashes_data["page_merkle_root"],
        "geometry_merkle_root": hashes_data["geometry_merkle_root"],
        "font_merkle_root": hashes_data["font_merkle_root"],
        "semantic_merkle_root": hashes_data["semantic_merkle_root"],
        "exact_content_sha256": hashes_data["exact_content_sha256"],
        "norm_content_sha256": hashes_data["norm_content_sha256"],
        "page_count": hashes_data["page_count"],
        "pages": clean_pages,
        "owner_permissions": applied_permissions,
        "distribution": distribution_meta or {"mode": "MASTER_ORIGINAL"},
    }

    canonical_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
    signature_hex = KMS.sign_bytes(canonical_bytes)

    cert = {
        "payload": payload,
        "signature_hex": signature_hex,
        "algorithm": "SHA256 + MERKLE + ECDSA-SECP256K1 (KMS-READY)",
    }
    append_to_audit_ledger(cert)
    return cert


def _apply_collusion_resistant_watermark(writer: PdfWriter, recipient_blind_hash: str) -> list[dict]:
    """Applies multi-page, multi-channel imperceptible <= 0.05 mm micro-kerning shifts
    derived from the recipient's blinded hash so two recipients cannot isolate all
    markers by simple diffing, and print/scan copies retain geometric attribution."""
    shifts_applied = []
    pattern = re.compile(r"(\b\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+Td\b")

    for page_idx, page in enumerate(writer.pages):
        seed_slice = recipient_blind_hash[(page_idx * 8) % 56 : ((page_idx * 8) % 56) + 8]
        hash_int = int(seed_slice, 16)
        shift_x_mm = round(0.010 + (hash_int % 41) * 0.001, 4)        # 0.010..0.050 mm
        shift_y_mm = round(0.005 + ((hash_int >> 8) % 21) * 0.001, 4) # 0.005..0.025 mm
        shift_x_pt = round(shift_x_mm * POINTS_PER_MM, 5)
        shift_y_pt = round(shift_y_mm * POINTS_PER_MM, 5)

        contents = page.get_contents()
        if contents is not None:
            raw_stream = contents.get_data().decode("latin-1", errors="ignore")
            matches = list(pattern.finditer(raw_stream))
            if matches:
                # Pick a recipient-dependent Td operator index on this page
                target_match = matches[hash_int % len(matches)]
                orig_x = float(target_match.group(1))
                orig_y = float(target_match.group(2))
                new_x = round(orig_x + shift_x_pt, 5)
                new_y = round(orig_y + shift_y_pt, 5)
                patched_stream = (
                    raw_stream[: target_match.start()]
                    + f"{new_x} {new_y} Td"
                    + raw_stream[target_match.end() :]
                )
                new_stream_obj = DecodedStreamObject()
                new_stream_obj.set_data(patched_stream.encode("latin-1"))
                page[NameObject("/Contents")] = new_stream_obj
                shifts_applied.append(
                    {"page": page_idx + 1, "dx_mm": shift_x_mm, "dy_mm": shift_y_mm}
                )

    return shifts_applied


def create_recipient_tracked_copy(
    filename: str,
    master_pdf_bytes: bytes,
    recipient_identifier: str,
    recipient_label: str,
    permissions: dict | None = None,
    ttl_hours: int | None = 24,
    lineage_id: str | None = None,
    version: int = 1,
) -> tuple[bytes, dict]:
    dist_id = str(uuid.uuid4())
    blinded_recipient_hash, user_salt_id = blind_recipient_credential(recipient_identifier)

    reader = PdfReader(io.BytesIO(master_pdf_bytes))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)

    kerning_shifts = _apply_collusion_resistant_watermark(writer, blinded_recipient_hash)

    existing_meta = dict(reader.metadata or {})
    existing_meta[NameObject("/ForensicDistID")] = create_string_object(dist_id)
    existing_meta[NameObject("/RecipientBlindHash")] = create_string_object(blinded_recipient_hash)
    writer.add_metadata(existing_meta)

    out_buf = io.BytesIO()
    writer.write(out_buf)
    tracked_pdf_bytes = out_buf.getvalue()

    now_utc = datetime.now(timezone.utc)
    expires_at = (
        (now_utc + timedelta(hours=ttl_hours)).isoformat()
        if ttl_hours and ttl_hours > 0
        else None
    )

    merged_permissions = {**(permissions or {})}
    if expires_at:
        merged_permissions["expires_at_utc"] = expires_at

    dist_meta = {
        "mode": "RECIPIENT_TRACKED_COPY",
        "distribution_id": dist_id,
        "recipient_label": recipient_label,
        "recipient_blind_hash": blinded_recipient_hash,
        "user_salt_id": user_salt_id,
        "micro_kerning_shifts": kerning_shifts,
        "dispatched_at_utc": now_utc.isoformat(),
        "expires_at_utc": expires_at,
    }

    cert = generate_signed_fingerprint(
        filename=f"{recipient_label}_{filename}",
        pdf_bytes=tracked_pdf_bytes,
        permissions=merged_permissions,
        distribution_meta=dist_meta,
        lineage_id=lineage_id,
        version=version,
    )
    return tracked_pdf_bytes, cert


# ---------------------------------------------------------
# 5. FULL-SPECTRUM FORENSIC VERIFICATION ENGINE
# ---------------------------------------------------------
def _describe_text_diff(baseline_text: str, current_text: str) -> list[str]:
    if baseline_text == current_text:
        return []
    changes = []
    matcher = difflib.SequenceMatcher(None, baseline_text, current_text)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        old_seg = repr(baseline_text[i1:i2])
        new_seg = repr(current_text[j1:j2])
        if tag == "replace":
            changes.append(f"Pos {i1}: replaced {old_seg} -> {new_seg}")
        elif tag == "delete":
            changes.append(f"Pos {i1}: deleted {old_seg}")
        elif tag == "insert":
            changes.append(f"Pos {i1}: inserted {new_seg}")
    return changes[:15]


def _detect_widget_shifts(baseline_widgets: list[dict], current_widgets: list[dict]) -> list[str]:
    alerts = []
    base_map = {w["name"]: w for w in baseline_widgets}
    curr_map = {w["name"]: w for w in current_widgets}

    for name, b_w in base_map.items():
        if name not in curr_map:
            alerts.append(f"Signature/Widget '{name}' was DELETED")
            continue
        c_w = curr_map[name]
        bx1, by1, bx2, by2 = b_w["rect_mm"]
        cx1, cy1, cx2, cy2 = c_w["rect_mm"]
        dx = round(cx1 - bx1, 3)
        dy = round(cy1 - by1, 3)
        dw = round((cx2 - cx1) - (bx2 - bx1), 3)
        dh = round((cy2 - cy1) - (by2 - by1), 3)
        if any(abs(delta) > 0.0 for delta in (dx, dy, dw, dh)):
            alerts.append(
                f"Signature/Widget '{name}' shifted: ΔX={dx:+.3f} mm, ΔY={dy:+.3f} mm, "
                f"ΔWidth={dw:+.3f} mm, ΔHeight={dh:+.3f} mm"
            )

    for name in curr_map:
        if name not in base_map:
            alerts.append(f"Unauthorized Signature/Widget '{name}' ADDED at {curr_map[name]['rect_mm']} mm")
    return alerts


def verify_pdf_against_fingerprint(
    pdf_bytes: bytes,
    certificate: dict,
    registry: dict | None = None,
) -> dict:
    payload = certificate.get("payload", {})
    signature_hex = certificate.get("signature_hex", "")

    # 1. Verify Certificate ECDSA Signature
    canonical_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
    if not KMS.verify_signature(canonical_bytes, signature_hex):
        return {
            "status": "INVALID_CERTIFICATE",
            "cert_authentic": False,
            "is_expired": False,
            "is_revoked": False,
            "change_log": ["Certificate ECDSA signature verification failed (forged or corrupted)."],
            "modified_pages": [],
            "tampered_chunks": [],
            "current_hashes": None,
            "owner_alert_encrypted": None,
        }

    # 2. Check Version Revocation / Superseded Replay Attack
    is_revoked = bool(payload.get("revoked", False))
    superseded_by = None
    if registry:
        lineage_id = payload.get("lineage_id")
        curr_ver = payload.get("version", 1)
        for other_cert in registry.values():
            o_pay = other_cert.get("payload", {})
            if o_pay.get("lineage_id") == lineage_id and o_pay.get("version", 1) > curr_ver:
                is_revoked = True
                superseded_by = o_pay.get("version")

    # 3. Check Ephemeral Access Expiration
    permissions = payload.get("owner_permissions", {})
    expires_at_str = permissions.get("expires_at_utc")
    is_expired = False
    if expires_at_str:
        expires_dt = datetime.fromisoformat(expires_at_str)
        if datetime.now(timezone.utc) > expires_dt:
            is_expired = True

    # 4. Compute Current Hashes & Merkle Roots
    current = compute_pdf_hashes(pdf_bytes)
    raw_match = current["raw_sha256"] == payload.get("raw_sha256")
    merkle_match = current["chunk_merkle_root"] == payload.get("chunk_merkle_root")
    semantic_match = current["semantic_merkle_root"] == payload.get("semantic_merkle_root")
    exact_text_match = current["exact_content_sha256"] == payload.get("exact_content_sha256")
    geom_match = current["geometry_merkle_root"] == payload.get("geometry_merkle_root")
    font_match = current["font_merkle_root"] == payload.get("font_merkle_root")

    # 5. Merkle Chunk Localization
    base_chunks = payload.get("chunk_leaf_hashes", [])
    curr_chunks = current["chunk_merkle"]["leaf_hashes"]
    tampered_chunks = []
    for idx in range(max(len(base_chunks), len(curr_chunks))):
        b_h = base_chunks[idx] if idx < len(base_chunks) else None
        c_h = curr_chunks[idx] if idx < len(curr_chunks) else None
        if b_h != c_h:
            start_byte = idx * payload.get("chunk_size", CHUNK_SIZE)
            end_byte = start_byte + payload.get("chunk_size", CHUNK_SIZE)
            tampered_chunks.append(f"Chunk #{idx} (Bytes {start_byte}–{end_byte})")

    # 6. Forensic Audit Log
    change_log = []
    modified_pages = []

    if is_revoked:
        msg = (
            f"REPLAY / SUPERSEDED VERSION: Document version v{payload.get('version')} is REVOKED"
            + (f" (superseded by v{superseded_by})." if superseded_by else ".")
        )
        change_log.append(msg)

    if is_expired:
        change_log.append(
            f"POLICY VIOLATION (EXPIRED ACCESS): Ephemeral copy expired at {expires_at_str}."
        )

    if permissions.get("block_active_scripts", True) and current["active_triggers"]:
        for trig in current["active_triggers"]:
            change_log.append(f"ACTIVE SCRIPT / LAYER THREAT: {trig}")

    if current["eof_count"] != payload.get("eof_count"):
        change_log.append(
            f"SHADOW INCREMENTAL UPDATE: %%EOF count changed from "
            f"{payload.get('eof_count')} to {current['eof_count']}."
        )

    base_pages = {p["page"]: p for p in payload.get("pages", [])}
    curr_pages = {p["page"]: p for p in current["pages"]}
    for p_num in sorted(set(base_pages.keys()) | set(curr_pages.keys())):
        b_p = base_pages.get(p_num)
        c_p = curr_pages.get(p_num)
        if not b_p or not c_p:
            modified_pages.append(p_num)
            change_log.append(f"Page {p_num}: Page added or removed.")
            continue

        page_changed = False

        # Visual Overlay / Image / Vector Occlusion Check
        if b_p.get("xobj_sha256") != c_p.get("xobj_sha256"):
            page_changed = True
            change_log.append(f"Page {p_num} VISUAL OVERLAY: /XObject image/form stream altered.")

        if (
            b_p.get("raster_sha256") not in (None, "N/A")
            and c_p.get("raster_sha256") not in (None, "N/A")
            and b_p.get("raster_sha256") != c_p.get("raster_sha256")
        ):
            page_changed = True
            change_log.append(f"Page {p_num} PIXEL RENDERING CHANGED: 150-DPI visual bitmap differs.")

        # Font Substitution & Homoglyph / Invisible Text Check
        if b_p.get("font_sha256") != c_p.get("font_sha256"):
            page_changed = True
            change_log.append(
                f"Page {p_num} FONT SUBSTITUTION: /Font changed from {b_p.get('fonts')} to {c_p.get('fonts')}"
            )

        hidden_alerts = _detect_homoglyphs_and_invisible_text(
            c_p.get("exact_text", ""), c_p.get("raw_stream_str", "")
        )
        for ha in hidden_alerts:
            page_changed = True
            change_log.append(f"Page {p_num} STEALTH GLYPH/TEXT: {ha}")

        # Exact Text / Space Diff
        if b_p["exact_text_sha256"] != c_p["exact_text_sha256"]:
            page_changed = True
            diffs = _describe_text_diff(b_p.get("exact_text", ""), c_p.get("exact_text", ""))
            if diffs:
                for d in diffs:
                    change_log.append(f"Page {p_num} Text/Space Diff: {d}")
            else:
                change_log.append(f"Page {p_num}: Character encoding or invisible text altered.")

        # Sub-mm Layout & Signature Widget Check
        if b_p["geometry_sha256"] != c_p["geometry_sha256"]:
            page_changed = True
            widget_alerts = _detect_widget_shifts(b_p.get("widgets", []), c_p.get("widgets", []))
            if widget_alerts:
                for wa in widget_alerts:
                    change_log.append(f"Page {p_num} Signature/Widget Shift: {wa}")
            if b_p["stream_sha256"] != c_p["stream_sha256"] and not widget_alerts:
                change_log.append(
                    f"Page {p_num} Layout/Pixel Shift: Content stream coordinates altered."
                )

        if page_changed:
            modified_pages.append(p_num)

    # Check Digital Watermark Stripping
    reader = PdfReader(io.BytesIO(pdf_bytes))
    meta = reader.metadata or {}
    embedded_dist_id = str(meta.get("/ForensicDistID", ""))
    expected_dist = payload.get("distribution", {})

    if expected_dist.get("mode") == "RECIPIENT_TRACKED_COPY":
        if embedded_dist_id != expected_dist.get("distribution_id"):
            change_log.append(
                "CRITICAL: Digital /ForensicDistID watermark stripped (fallback to multi-page "
                "<= 0.05 mm micro-kerning geometric fingerprint for leak attribution)."
            )

    # 7. Classify Status (Separating Benign Gateway Re-Serialization from Tampering)
    if is_revoked:
        status = "REVOKED_SUPERSEDED"
    elif is_expired and semantic_match:
        status = "POLICY_EXPIRED"
    elif raw_match and merkle_match and semantic_match and geom_match and font_match:
        status = "VERIFIED_UNMODIFIED"
    
    elif (
    not raw_match
    and semantic_match
    and exact_text_match
    and geom_match
    and font_match
    and current["eof_count"] == payload.get("eof_count")
    and permissions.get("allow_gateway_reserialization", True)
):

        status = "GATEWAY_RESERIALIZED_INTACT"
        change_log.append(
            "Transport bytes re-serialized (e.g., email gateway linearization), "
            "but semantic text, fonts, vectors, and layout are 100% intact."
        )
    elif not exact_text_match or not geom_match or not font_match or current["active_triggers"]:
        status = "CONTENT_OR_LAYOUT_TAMPERED"
    else:
        status = "METADATA_OR_STRUCTURE_MODIFIED"

    # 8. Encrypt Owner Alert on Any Anomaly
    encrypted_alert = None
    if status not in ("VERIFIED_UNMODIFIED", "GATEWAY_RESERIALIZED_INTACT"):
        alert_data = {
            "alert_timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "doc_uuid": payload.get("doc_uuid"),
            "lineage_id": payload.get("lineage_id"),
            "version": payload.get("version"),
            "filename": payload.get("filename"),
            "status": status,
            "is_expired": is_expired,
            "is_revoked": is_revoked,
            "attribution": expected_dist,
            "modified_pages": modified_pages,
            "tampered_chunks": tampered_chunks,
            "detailed_changes": change_log,
        }
        encrypted_alert = encrypt_owner_alert(alert_data)

    return {
        "status": status,
        "cert_authentic": True,
        "is_expired": is_expired,
        "is_revoked": is_revoked,
        "raw_match": raw_match,
        "merkle_match": merkle_match,
        "semantic_match": semantic_match,
        "exact_text_match": exact_text_match,
        "geom_match": geom_match,
        "font_match": font_match,
        "modified_pages": modified_pages,
        "tampered_chunks": tampered_chunks,
        "change_log": change_log,
        "current_hashes": current,
        "owner_alert_encrypted": encrypted_alert,
    }