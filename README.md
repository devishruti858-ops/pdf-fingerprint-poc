Forensic Document Verification POC
An end-to-end Cryptographic PDF Fingerprinting, Leak Attribution, and EVM Blockchain Anchoring Proof of Concept. It pairs a multi-layer Python PDF forensic engine with an Ethereum-compatible Solidity smart contract (DocumentHashVault.sol) to guarantee document integrity, sub-millimeter layout precision, zero-PII recipient tracking, and immutable on-chain verification.

1. Key Capabilities
Multi-Layer Cryptographic Fingerprinting: Computes five compact 32-byte (bytes32) digests per PDF:
rawHash — Full-file SHA-256 + %%EOF incremental update counter.
chunkMerkleRoot — Binary SHA-256 Merkle tree root over 64 KB chunks (scales to large files and isolates tampered byte ranges).
visualMerkleRoot — Canonical RGB pixel raster / stream commitment (catches white-box overlays and /OCG hidden layers).
exactContentHash — Un-normalized text SHA-256 + /Font dictionary & homoglyph check (catches single extra spaces, font swaps, and Cyrillic spoofing).
geometryMerkleRoot — Content stream matrix & signature widget /Rect coordinates in millimeters (catches $\ge 0.001\text{ mm}$ shifts).
Immutable EVM Smart Contract (DocumentHashVault.sol):
Anchors document hashes, issuer wallet address (msg.sender), UTC timestamp (block.timestamp), and monotonic version numbers on-chain.
Provides gas-free (external view) retrieval and verification functions (getDocument, getDocIdByRawHash, verifyDocumentHashes).
Enforces owner-only revocation (revokeDocument) to block replay of superseded versions.
Zero-PII Leak Attribution & Privacy Compliance:
Generates isolated recipient copies with digital /ForensicDistID metadata tags, $0.010\text{–}0.050\text{ mm}$ micro-kerning shifts, and corner micro-dots.
Blinds customer emails/IDs using HMAC-SHA256(pepper + per_user_salt, identifier) and supports GDPR/DPDP crypto-shredding by deleting per-user salts.
Encrypts tamper reports via ECIES (ECDH + AES-256-GCM) so only the document owner's private key can decrypt forensic alerts.

2. Project Structure
blockchain-doc-verification-poc/
├── DocumentHashVault.sol          # Solidity ^0.8.20 smart contract for hash storage & verification
├── blockchain_doc_poc.py          # Standalone Web3 compile, deploy, anchor, retrieve & verify POC
├── fingerprint_engine.py          # Multi-layer PDF hashing, Merkle trees, steganography & diff engine
├── app.py                         # Multi-tab Streamlit UI (Register, Batch Verify, Decrypt, Ledger)
├── make_test_pdfs.py              # Generates synthetic attack PDFs (spaces, shifts, fonts, %%EOF, JS, overlays)
├── keys/                          # Auto-generated ECDSA keys, HMAC pepper & per-user salts (gitignored)
├── fingerprint_registry.json      # Local baseline certificate cache
└── audit_ledger.jsonl             # Hash-chained append-only local audit log

3. Prerequisites & Installation
Python: 3.10 or higher
Solidity Compiler: 0.8.20 (installed automatically by py-solc-x on first run)
Install all required dependencies:
pip install streamlit pypdf pymupdf cryptography web3 py-solc-x "eth-tester[py-evm]"
(Note: pymupdf enables 150-DPI visual pixel raster hashing; if omitted, the engine gracefully falls back to PDF stream and /XObject hashing.)

4. Quick Start
A. Run the Standalone Blockchain POC
Compiles DocumentHashVault.sol, deploys it to a local EVM node (or automatically falls back to an in-memory EVM if port 8545 is closed), anchors an original PDF, retrieves the on-chain record, and verifies both clean and tampered PDFs:
python blockchain_doc_poc.py
B. Generate Adversarial Test PDFs
Creates test contracts covering extra spaces (USD  5,000), a 1.0 mm signature box shift, font substitution (/Helvetica  /Courier), stealth %%EOF incremental appends, white-box visual overlays, and /OpenAction JavaScript triggers:
python make_test_pdfs.py
C. Launch the Interactive Verification Dashboard
streamlit run app.py
Tab 1 (Register & Parallel Dispatch): Upload contract_original.pdf to register a master baseline or generate a .zip bundle of uniquely watermarked recipient copies with optional expiration TTLs.
Tab 2 (Batch Verify): Upload multiple PDFs at once to run on-chain + local forensic verification and inspect the layer-by-layer diff table.
Tab 3 (Owner Console & GDPR Erasure): Revoke superseded versions, decrypt ECIES forensic alerts with the owner private key, or crypto-shred recipient salts.
Tab 4 (Audit Ledger): Inspect the hash-chained append-only audit log and anchor batch Merkle roots.

5. Network Configuration (Local, Hyperledger Besu & Polygon)
Because DocumentHashVault.sol targets standard EVM bytecode, you can switch networks via environment variables without changing application code:
Target Environment
RPC Endpoint (BLOCKCHAIN_RPC_URL)
Notes
In-Memory EVM (Zero Setup)
(Leave unset or port 8545 closed)
Automatically uses EthereumTesterProvider for instant local testing.
Hardhat / Foundry Anvil
http://127.0.0.1:8545
Start anvil or npx hardhat node in a separate terminal.
Hyperledger Besu (QBFT)
http://127.0.0.1:8545
Recommended for private enterprise consortiums (instant finality, zero gas).
Polygon Amoy Testnet
https://rpc-amoy.polygon.technology
Set BLOCKCHAIN_PRIVATE_KEY to a wallet funded with testnet POL.

Example environment configuration:
export BLOCKCHAIN_RPC_URL="http://127.0.0.1:8545"
export BLOCKCHAIN_PRIVATE_KEY="0xYOUR_PRIVATE_KEY"

6. Smart Contract Reference (DocumentHashVault.sol)
Function
Mutability
Description
anchorDocument(docId, rawHash, chunkRoot, visualRoot, exactTextHash, geomRoot, version)
external (Writes state)
Stores all five 32-byte hashes, msg.sender, block.timestamp, and version. Prevents overwriting existing IDs or hashes.
getDocument(docId)
external view (0 gas)
Returns stored hashes, issuer address, UTC anchor timestamp, version, and revocation status.
getDocIdByRawHash(rawHash)
external view (0 gas)
Reverse lookup returning docId for an unmodified file's raw SHA-256 hash.
verifyDocumentHashes(docId, ...)
external view (0 gas)
Compares candidate hashes against the on-chain baseline and returns per-layer match flags.
revokeDocument(docId)
external (Owner only)
Marks a document as revoked (onlyOwner modifier restricts execution to original issuer).

7. Security & Production Checklist
Key Storage: Replace local files in keys/ (issuer_private.pem, credential_pepper.bin) with AWS KMS, Azure Key Vault, or an HSM before production deployment.
Batch Anchoring: For high daily document volumes, aggregate individual document roots into a single daily Merkle root on-chain and store Merkle inclusion proofs per document to minimize gas fees.
Git Hygiene: Ensure keys/, *.pem, *.bin, fingerprint_registry.json, and audit_ledger.jsonl are excluded in .gitignore.

License
This project is licensed under the MIT License — see the LICENSE file for details.
