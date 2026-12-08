import io
import json
import os
import zipfile
import streamlit as st
from pypdf import PdfReader
from fingerprint_engine import (
    HAS_RASTER_RENDERER,
    LEDGER_PATH,
    create_recipient_tracked_copy,
    crypto_shred_recipient,
    decrypt_owner_alert,
    generate_signed_fingerprint,
    verify_pdf_against_fingerprint,
)

REGISTRY_FILE = "fingerprint_registry.json"


def load_registry() -> dict:
    if os.path.exists(REGISTRY_FILE):
        with open(REGISTRY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_to_registry(cert: dict) -> str:
    registry = load_registry()
    doc_id = cert["payload"]["doc_uuid"][:12]
    registry[doc_id] = cert
    with open(REGISTRY_FILE, "w", encoding="utf-8") as f:
        json.dump(registry, f, indent=2)
    return doc_id


def auto_match_certificate(pdf_bytes: bytes, registry: dict) -> dict | None:
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        meta = reader.metadata or {}
        dist_id = str(meta.get("/ForensicDistID", ""))
        if dist_id:
            for cert in registry.values():
                if cert["payload"].get("distribution", {}).get("distribution_id") == dist_id:
                    return cert
    except Exception:
        pass
    return None


st.set_page_config(page_title="Enterprise PDF Fingerprinting & Forensic POC", layout="wide")
st.title("Forensic PDF Fingerprinting, Merkle Ledger & Leak Attribution")
st.caption(
    f"SHA-256 + Merkle Trees + Collusion-Resistant <=0.05mm Steganography + "
    f"Active Script/Layer Guard + Version Revocation | Raster Pixel Hashing: "
    f"{'ENABLED (PyMuPDF)' if HAS_RASTER_RENDERER else 'Stream/XObject Mode (install pymupdf for 150-DPI pixel hash)'}"
)

tab1, tab2, tab3, tab4 = st.tabs(
    [
        "1. Register & Parallel Dispatch",
        "2. Batch Verify Uploaded Documents",
        "3. Version Revocation & GDPR Erasure",
        "4. Owner Alert Decryptor & Merkle Ledger",
    ]
)

# ---------------------------------------------------------
# TAB 1: MASTER FINGERPRINT & PARALLEL RECIPIENT COPIES
# ---------------------------------------------------------
with tab1:
    st.subheader("Owner Policy & Document Registration")
    uploaded_orig = st.file_uploader("Upload Original Master PDF", type=["pdf"], key="orig_pdf")

    with st.expander("Configure Owner Security & Transport Policies", expanded=True):
        c1, c2, c3, c4 = st.columns(4)
        allow_text = c1.checkbox("Allow text edits", value=False)
        allow_sig_move = c2.checkbox("Allow signature box movement", value=False)
        allow_gateway = c3.checkbox("Tolerate benign gateway compression", value=True)
        block_scripts = c4.checkbox("Block /JavaScript & /OCG layers", value=True)

        v_col1, v_col2 = st.columns(2)
        lineage_input = v_col1.text_input(
            "Document Lineage ID (leave blank for new document, or paste existing Lineage ID to publish a newer version)",
            value="",
        )
        version_num = v_col2.number_input("Document Version Number", min_value=1, value=1)

    permissions = {
        "allow_text_edit": allow_text,
        "allow_signature_box_move": allow_sig_move,
        "max_position_drift_mm": 0.0 if not allow_sig_move else 1.0,
        "allow_gateway_reserialization": allow_gateway,
        "block_active_scripts": block_scripts,
    }

    if uploaded_orig is not None:
        master_bytes = uploaded_orig.read()
        active_lineage = lineage_input.strip() or None

        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown("#### Option A: Register Master Baseline")
            if st.button("Generate Master Signed Fingerprint", type="primary"):
                cert = generate_signed_fingerprint(
                    uploaded_orig.name,
                    master_bytes,
                    permissions=permissions,
                    lineage_id=active_lineage,
                    version=int(version_num),
                )
                doc_id = save_to_registry(cert)
                st.success(
                    f"Master Registered (ID: `{doc_id}` | Lineage: `{cert['payload']['lineage_id']}` | v{version_num})"
                )
                st.json(
                    {
                        "lineage_id": cert["payload"]["lineage_id"],
                        "version": cert["payload"]["version"],
                        "raw_sha256": cert["payload"]["raw_sha256"],
                        "chunk_merkle_root": cert["payload"]["chunk_merkle_root"],
                        "semantic_merkle_root": cert["payload"]["semantic_merkle_root"],
                        "active_triggers_detected": cert["payload"]["active_triggers"],
                    }
                )
                st.download_button(
                    "Download Master Certificate (.json)",
                    data=json.dumps(cert, indent=2),
                    file_name=f"{uploaded_orig.name}.fingerprint.json",
                    mime="application/json",
                )

        with col_b:
            st.markdown("#### Option B: Parallel Recipient Dispatch (Zero-PII + Anti-Collusion)")
            ttl_hours = st.number_input(
                "Ephemeral Access Expiration (hours, 0 = no expiry)",
                min_value=0,
                max_value=8760,
                value=24,
            )
            recipients_raw = st.text_area(
                "Recipients (one per line: Alias, Email_or_ID)",
                value="Recipient_Alice, alice@example.com\nRecipient_Bob, bob@example.com",
                height=100,
            )
            if st.button("Generate Tracked Recipient Bundle (.zip)"):
                zip_buffer = io.BytesIO()
                created_summary = []
                shared_lineage = active_lineage or None
                with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
                    for line in recipients_raw.strip().splitlines():
                        if "," not in line:
                            continue
                        alias, identifier = [part.strip() for part in line.split(",", 1)]
                        tracked_bytes, r_cert = create_recipient_tracked_copy(
                            filename=uploaded_orig.name,
                            master_pdf_bytes=master_bytes,
                            recipient_identifier=identifier,
                            recipient_label=alias,
                            permissions=permissions,
                            ttl_hours=int(ttl_hours),
                            lineage_id=shared_lineage,
                            version=int(version_num),
                        )
                        if shared_lineage is None:
                            shared_lineage = r_cert["payload"]["lineage_id"]
                        save_to_registry(r_cert)
                        zf.writestr(f"{alias}_{uploaded_orig.name}", tracked_bytes)
                        zf.writestr(
                            f"{alias}_{uploaded_orig.name}.fingerprint.json",
                            json.dumps(r_cert, indent=2),
                        )
                        dist = r_cert["payload"]["distribution"]
                        created_summary.append(
                            {
                                "Alias": alias,
                                "Salt ID (GDPR)": dist["user_salt_id"],
                                "Blinded Hash": dist["recipient_blind_hash"][:16] + "...",
                                "Micro-Kerning Channels": str(dist["micro_kerning_shifts"]),
                                "Expires (UTC)": dist["expires_at_utc"] or "Never",
                            }
                        )

                if created_summary:
                    st.success(f"Generated {len(created_summary)} anti-collusion watermarked copies.")
                    st.table(created_summary)
                    st.download_button(
                        "Download Recipient Dispatch Package (.zip)",
                        data=zip_buffer.getvalue(),
                        file_name="tracked_recipient_bundle.zip",
                        mime="application/zip",
                    )

# ---------------------------------------------------------
# TAB 2: MULTI-FILE VERIFICATION & FORENSIC DIFF TABLE
# ---------------------------------------------------------
with tab2:
    st.subheader("Batch Verify Multiple Uploaded PDFs")
    uploaded_files = st.file_uploader(
        "Upload one or more PDFs to inspect",
        type=["pdf"],
        accept_multiple_files=True,
        key="batch_verify_pdfs",
    )

    registry = load_registry()
    manual_cert_file = st.file_uploader(
        "Optional: Upload a specific .fingerprint.json (otherwise auto-matched)",
        type=["json"],
        key="manual_cert",
    )
    manual_cert = json.load(manual_cert_file) if manual_cert_file else None

    if uploaded_files and st.button("Run Full-Spectrum Forensic Verification", type="primary"):
        for up_file in uploaded_files:
            st.markdown("---")
            st.markdown(f"### File: `{up_file.name}`")
            f_bytes = up_file.read()

            cert = manual_cert or auto_match_certificate(f_bytes, registry)
            if cert is None and registry:
                cert = list(registry.values())[-1]

            if cert is None:
                st.error("No baseline certificate found. Register the original PDF in Tab 1 first.")
                continue

            
            try:
                res = verify_pdf_against_fingerprint(
                    f_bytes, cert, registry=registry
                )
            except Exception as e:
                st.error(
                    f"Could not verify {up_file.name}. "
                    f"The PDF may be damaged or unreadable. Details: {e}"
                )
                continue

            status = res["status"]

            dist_info = cert["payload"].get("distribution", {})

            if dist_info.get("mode") == "RECIPIENT_TRACKED_COPY":
                st.info(
                    f"**Attribution Trace:** Issued to **{dist_info.get('recipient_label')}** "
                    f"| Blinded Hash: `{dist_info.get('recipient_blind_hash')[:16]}...` "
                    f"| Salt ID: `{dist_info.get('user_salt_id')}` "
                    f"| Micro-Kerning: `{dist_info.get('micro_kerning_shifts')}`"
                )

            if status == "VERIFIED_UNMODIFIED":
                st.success("VERIFIED UNMODIFIED: 100% byte, Merkle, semantic, font, and layout match.")
            elif status == "GATEWAY_RESERIALIZED_INTACT":
                st.info("GATEWAY RE-SERIALIZED (INTACT): Transport bytes changed, semantic & visual content verified.")
            elif status == "REVOKED_SUPERSEDED":
                st.error("REVOKED / REPLAY BLOCKED: This document version has been revoked or superseded.")
            elif status == "POLICY_EXPIRED":
                st.error("POLICY VIOLATION: This ephemeral recipient copy has EXPIRED.")
            elif status == "METADATA_OR_STRUCTURE_MODIFIED":
                st.warning("METADATA / STRUCTURE MODIFIED: File bytes or %%EOF markers changed.")
            elif status == "CONTENT_OR_LAYOUT_TAMPERED":
                st.error(
                    f"TAMPERING DETECTED on Page(s) {res['modified_pages']} | "
                    f"Modified Byte Chunks: {res['tampered_chunks']}"
                )
            else:
                st.error("INVALID CERTIFICATE: ECDSA signature check failed.")

            if res["current_hashes"]:
                base = cert["payload"]
                curr = res["current_hashes"]
                diff_summary = " ; ".join(res["change_log"]) if res["change_log"] else "None (Exact Match)"

                st.table(
                    [
                        {
                            "Verification Layer": "Transport Bytes & %%EOF Markers",
                            "Baseline Hash": base["raw_sha256"][:18] + "...",
                            "Uploaded Hash": curr["raw_sha256"][:18] + "...",
                            "Status": "MATCH" if res["raw_match"] else "CHANGED",
                            "Forensic Change Details": (
                                f"Identical (%%EOF={curr['eof_count']})"
                                if res["raw_match"]
                                else f"Delta: {curr['byte_length'] - base['byte_length']:+d} B | %%EOF: {base['eof_count']}->{curr['eof_count']}"
                            ),
                        },
                        {
                            "Verification Layer": "64KB Chunk Merkle Root",
                            "Baseline Hash": base["chunk_merkle_root"][:18] + "...",
                            "Uploaded Hash": curr["chunk_merkle_root"][:18] + "...",
                            "Status": "MATCH" if res["merkle_match"] else "CHANGED",
                            "Forensic Change Details": (
                                "All chunks intact" if res["merkle_match"] else ", ".join(res["tampered_chunks"])
                            ),
                        },
                        {
                            "Verification Layer": "Semantic & Visual Overlay Merkle",
                            "Baseline Hash": base.get("semantic_merkle_root", "")[:18] + "...",
                            "Uploaded Hash": curr["semantic_merkle_root"][:18] + "...",
                            "Status": "MATCH" if res["semantic_match"] else "TAMPERED",
                            "Forensic Change Details": (
                                "Text, XObjects, vectors & fonts intact" if res["semantic_match"] else diff_summary
                            ),
                        },
                        {
                            "Verification Layer": "Exact Text, Spaces, Scripts & Version",
                            "Baseline Hash": base["exact_content_sha256"][:18] + "...",
                            "Uploaded Hash": curr["exact_content_sha256"][:18] + "...",
                            "Status": "MATCH" if (res["exact_text_match"] and not res["is_expired"] and not res["is_revoked"]) else "VIOLATION",
                            "Forensic Change Details": diff_summary,
                        },
                        {
                            "Verification Layer": "Sub-mm Layout & Signature Rects",
                            "Baseline Hash": base["geometry_merkle_root"][:18] + "...",
                            "Uploaded Hash": curr["geometry_merkle_root"][:18] + "...",
                            "Status": "MATCH" if res["geom_match"] else "SHIFTED",
                            "Forensic Change Details": (
                                "All coordinates & signature boxes locked (0.000 mm drift)" if res["geom_match"] else diff_summary
                            ),
                        },
                    ]
                )

            if res["owner_alert_encrypted"]:
                with st.expander("Encrypted Owner Forensic Alert Payload (ECIES-AES256-GCM)"):
                    st.code(json.dumps(res["owner_alert_encrypted"], indent=2), language="json")

# ---------------------------------------------------------
# TAB 3: VERSION REVOCATION & GDPR CRYPTO-SHREDDING
# ---------------------------------------------------------
with tab3:
    st.subheader("Document Version Revocation & GDPR/DPDP Crypto-Shredding")
    reg = load_registry()
    if not reg:
        st.info("No registered documents in registry yet.")
    else:
        col_r1, col_r2 = st.columns(2)
        with col_r1:
            st.markdown("#### Revoke a Document Version (Anti-Replay)")
            doc_keys = {
                f"{k} | {v['payload']['filename']} (v{v['payload'].get('version', 1)} | Revoked={v['payload'].get('revoked', False)})": k
                for k, v in reg.items()
            }
            selected_doc = st.selectbox("Select document record to revoke:", list(doc_keys.keys()))
            if st.button("Revoke Selected Version"):
                target_id = doc_keys[selected_doc]
                reg[target_id]["payload"]["revoked"] = True
                with open(REGISTRY_FILE, "w", encoding="utf-8") as f:
                    json.dump(reg, f, indent=2)
                st.warning(f"Document `{target_id}` marked as REVOKED. Any future verification will block replay.")

        with col_r2:
            st.markdown("#### GDPR / DPDP Right to Erasure (Crypto-Shredding)")
            salt_id_input = st.text_input("Enter Recipient Salt ID to destroy PII link:")
            if st.button("Crypto-Shred Recipient Salt") and salt_id_input.strip():
                if crypto_shred_recipient(salt_id_input.strip()):
                    st.success("Recipient salt overwritten with zeros. PII link permanently erased while Merkle audit log remains valid.")
                else:
                    st.error("Salt ID not found.")

# ---------------------------------------------------------
# TAB 4: OWNER ALERT DECRYPTOR & APPEND-ONLY MERKLE LEDGER
# ---------------------------------------------------------
with tab4:
    st.subheader("Decrypt Forensic Reports & Inspect Append-Only Merkle Ledger")
    enc_input = st.text_area("Paste Encrypted Owner Alert JSON from Tab 2", height=160)
    if st.button("Decrypt Report with Owner Private Key") and enc_input.strip():
        try:
            decrypted = decrypt_owner_alert(json.loads(enc_input))
            st.success("Decrypted Owner Forensic Report:")
            st.json(decrypted)
        except Exception as e:
            st.error(f"Decryption failed: {e}")

    st.markdown("---")
    st.markdown("#### Tamper-Evident Append-Only Merkle Ledger (`merkle_audit_ledger.jsonl`)")
    if os.path.exists(LEDGER_PATH):
        with open(LEDGER_PATH, "r", encoding="utf-8") as f:
            entries = [json.loads(line) for line in f if line.strip()]
        st.dataframe(entries, use_container_width=True)
    else:
        st.info("No ledger blocks recorded yet.")