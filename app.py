# =============================================================================
# DESIGN AND IMPLEMENTATION OF A DECENTRALIZED IDENTITY (DID) SYSTEM
# FOR PREVENTING FINANCIAL IMPERSONATION
# =============================================================================
#
# Deployment target:
#   Render / Python Web Service
#
# Modules:
#   1. Home
#   2. credential Creation
#   3. Verification
#   4. Revocation
#
# Cryptography:
#   - Ed25519 digital signatures via PyNaCl
#   - did:key decentralized identifiers
#   - SHA-256 hash-chained append-only ledger
#   - Salted SHA-256 account binding
#
# IMPORTANT:
# This is an academic prototype. The in-memory dictionaries are intentionally
# used to demonstrate the system. Data will reset when the application restarts.
# =============================================================================


# =============================================================================
# 1. IMPORTS
# =============================================================================

import os
import json
import hashlib
import secrets
import uuid
import base58

from datetime import datetime, timedelta, timezone

from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError

import gradio as gr


# =============================================================================
# 2. CORE UTILITIES
# =============================================================================

def now_iso():
    """return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonicalize(obj):
    """
    Deterministic JSON serialization.

    Signing and verification must operate on byte-for-byte identical data.
    Therefore:
      - dictionary keys are sorted
      - unnecessary whitespace is removed
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """return SHA-256 hash as hexadecimal."""
    return hashlib.sha256(data).hexdigest()


# =============================================================================
# 3. DECENTRALIZED IDENTIFIERS - did:key
# =============================================================================

# Multicodec prefix for Ed25519 public keys.
ED25519_MULTICODEC = b"\xed\x01"


def public_key_to_did(verify_key: VerifyKey) -> str:
    """
    Convert an Ed25519 public key into a did:key identifier.

    Format:

        did:key:z + base58btc(multicodec_prefix + public_key)
    """
    payload = ED25519_MULTICODEC + bytes(verify_key)

    return (
        "did:key:z"
        + base58.b58encode(payload).decode("ascii")
    )


def resolve_did(did: str) -> VerifyKey:
    """
    Resolve a did:key by extracting the Ed25519 public key
    Directly from the DID.

    No external DID registry is required.
    """
    if not isinstance(did, str):
        raise ValueError("DID must be a string.")

    if not did.startswith("did:key:z"):
        raise ValueError(
            "Unsupported DID method. Expected did:key."
        )

    encoded = did[len("did:key:z"):]

    if not encoded:
        raise ValueError("DID contains no encoded key.")

    try:
        payload = base58.b58decode(encoded)
    except Exception as exc:
        raise ValueError(
            F"Invalid Base58 encoding: {exc}"
        )

    if len(payload) != 34:
        raise ValueError(
            "Invalid Ed25519 did:key length."
        )

    if payload[:2] != ED25519_MULTICODEC:
        raise ValueError(
            "DID does not contain an Ed25519 public key."
        )

    try:
        return VerifyKey(payload[2:])
    except Exception as exc:
        raise ValueError(
            F"Invalid Ed25519 public key: {exc}"
        )


# =============================================================================
# 4. IN-MEMORY SYSTEM STATE
# =============================================================================
#
# Production implementation:
#
#   WALLETS          -> secure mobile wallets / key management
#   TRUSTED_ISSUERS  -> institutional trust registry
#   CREDENTIALS      -> persistent credential database
#   REVOKED          -> blockchain/smart contract revocation registry
#   LEDGER           -> distributed blockchain network
#
# for this academic prototype, these are kept in memory.
# =============================================================================

WALLETS = {}
TRUSTED_ISSUERS = {}
CREDENTIALS = {}
REVOKED = {}
LEDGER = []


# =============================================================================
# 5. HASH-CHAINED LEDGER
# =============================================================================

def add_block(event: str, data: dict) -> dict:
    """
    Add an event to the simulated append-only ledger.

    Every block contains:
      - its index
      - timestamp
      - event type
      - event data
      - previous block hash
      - its own SHA-256 hash

    Therefore, modifying an earlier block breaks the chain.
    """

    previous_hash = (
        LEDGER[-1]["hash"]
        if LEDGER
        else "0" * 64
    )

    block = {
        "index": len(LEDGER),
        "timestamp": now_iso(),
        "event": event,
        "data": data,
        "prev_hash": previous_hash,
    }

    block["hash"] = sha256_hex(
        canonicalize(block)
    )

    LEDGER.append(block)

    return block


def verify_chain():
    """
    Recalculate every block hash and previous-hash link.
    """

    for i, block in enumerate(LEDGER):

        # Reconstruct block without its stored hash.
        body = {
            "Key": value
            for key, value in block.items()
            if key != "hash"
        }

        calculated_hash = sha256_hex(
            canonicalize(body)
        )

        if block["hash"] != calculated_hash:
            return (
                False,
                F"block {i} content was altered."
            )

        expected_previous = (
            LEDGER[i - 1]["hash"]
            if i > 0
            else "0" * 64
        )

        if block["prev_hash"] != expected_previous:
            return (
                False,
                F"block {i} chain link is broken."
            )

    return True, "Chain intact."


# =============================================================================
# 6. IDENTITY CREATION
# =============================================================================

def create_identity(name: str, role: str) -> str:
    """
    Generate an Ed25519 key pair and derive the DID from the public key.
    """

    signing_key = SigningKey.generate()

    did = public_key_to_did(
        signing_key.verify_key
    )

    WALLETS[did] = {
        "name": name,
        "role": role,
        "signing_key": signing_key,
    }

    # Issuers must be registered in the trust registry.
    if role == "issuer":

        TRUSTED_ISSUERS[did] = name

        add_block(
            "ISSUER_ONBOARDED",
            {
                "did": did,
                "institution": name,
            }
        )

    return did


# =============================================================================
# 7. CREDENTIAL CREATION
# =============================================================================

def issue_credential(
    issuer_did,
    holder_did,
    full_name,
    account_number,
    tier,
    valid_days
):
    """
    Issue a cryptographically signed Verifiable credential.

    Security properties:

    1. Only registered issuers can issue credentials.
    2. The credential is digitally signed using Ed25519.
    3. The account number is not stored directly.
    4. A salted SHA-256 hash binds the credential to the account.
    5. Any modification of signed fields invalidates the signature.
    """

    # -------------------------------------------------------------------------
    # Validate issuer
    # -------------------------------------------------------------------------

    if issuer_did not in WALLETS:
        return None, "Unknown issuer DID."

    if issuer_did not in TRUSTED_ISSUERS:
        return (
            None,
            "That DID is not a registered financial institution."
        )

    # -------------------------------------------------------------------------
    # Validate holder
    # -------------------------------------------------------------------------

    if holder_did not in WALLETS:
        return None, "Unknown holder DID."

    if WALLETS[holder_did]["role"] != "holder":
        return None, "Selected identity is not a holder."

    # -------------------------------------------------------------------------
    # Validate information
    # -------------------------------------------------------------------------

    if not full_name or not full_name.strip():
        return None, "Full name is required."

    if not account_number or not account_number.strip():
        return None, "account / BVN number is required."

    try:
        valid_days = int(valid_days)
    except (TypeError, ValueError):
        return None, "Validity period must be a number."

    if valid_days < 0:
        return None, "Validity period cannot be negative."

    # -------------------------------------------------------------------------
    # account binding
    # -------------------------------------------------------------------------

    salt = secrets.token_hex(16)

    binding_hash = sha256_hex(
        (
            salt
            + account_number.strip()
        ).encode("utf-8")
    )

    # -------------------------------------------------------------------------
    # Validity period
    # -------------------------------------------------------------------------

    issued = datetime.now(timezone.utc)

    expires = (
        issued
        + timedelta(days=valid_days)
    )

    # -------------------------------------------------------------------------
    # Build credential
    # -------------------------------------------------------------------------

    credential = {
        "@context": [
            "https://www.w3.org/2018/credentials/v1",
            "https://w3id.org/security/suites/ed25519-2020/v1",
        ],

        "id": (
            "urn:uuid:"
            + str(uuid.uuid4())
        ),

        "type": [
            "VerifiableCredential",
            "FinancialIdentityCredential",
        ],

        "issuer": issuer_did,

        "issuanceDate": issued.strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),

        "expirationDate": expires.strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),

        "credentialSubject": {
            "id": holder_did,

            "fullName": full_name.strip(),

            "accountTier": tier,

            "institution": TRUSTED_ISSUERS[
                issuer_did
            ],

            "accountBinding": {
                "algorithm": "SHA-256",
                "salt": salt,
                "hash": binding_hash,
            },
        },
    }

    # -------------------------------------------------------------------------
    # Sign credential
    # -------------------------------------------------------------------------

    signing_key = WALLETS[
        issuer_did
    ]["signing_key"]

    signature = signing_key.sign(
        canonicalize(credential)
    ).signature

    # -------------------------------------------------------------------------
    # Attach proof
    # -------------------------------------------------------------------------

    credential["proof"] = {
        "type": "Ed25519Signature2020",

        "created": now_iso(),

        "verificationMethod": (
            issuer_did
            + "#key-1"
        ),

        "proofPurpose": "assertionMethod",

        "proofValue": (
            "z"
            + base58.b58encode(
                signature
            ).decode("ascii")
        ),
    }

    # -------------------------------------------------------------------------
    # Store credential
    # -------------------------------------------------------------------------

    credential_id = credential["id"]

    CREDENTIALS[
        credential_id
    ] = credential

    # -------------------------------------------------------------------------
    # record issuance on ledger
    # -------------------------------------------------------------------------

    add_block(
        "CREDENTIAL_ISSUED",
        {
            "credential_id": credential_id,
            "issuer": issuer_did,
            "subject": holder_did,
            "credential_hash": sha256_hex(
                canonicalize(credential)
            ),
        }
    )

    return (
        credential,
        "credential issued and signed successfully."
    )


# =============================================================================
# 8. CREDENTIAL VERIFICATION
# =============================================================================

def verify_credential(
    Credential_json: str,
    Account_challenge: str = ""
):
    """
    Six-stage credential verification pipeline.

    Stage 1 - Structural integrity
    Stage 2 - DID resolution
    Stage 3 - Issuer trust
    Stage 4 - Digital signature
    Stage 5 - Validity period
    Stage 6 - Revocation status

    Optional:
    Stage 7 - Holder/account binding
    """

    checks = []

    # =========================================================================
    # STAGE 1 - STRUCTURE
    # =========================================================================

    try:
        credential = json.loads(
            Credential_json
        )

    except Exception as exc:

        return (
            "REJECTED",
            [
                (
                    "Structure",
                    False,
                    F"not valid JSON: {exc}"
                )
            ]
        )

    if not isinstance(
        credential,
        Dict
    ):
        return (
            "REJECTED",
            [
                (
                    "Structure",
                    False,
                    "credential must be a JSON object."
                )
            ]
        )

    Required_fields = [
        "id",
        "issuer",
        "credentialSubject",
        "proof",
        "expirationDate",
    ]

    missing = [
        Field
        for field in required_fields
        if field not in credential
    ]

    if missing:

        return (
            "REJECTED",
            [
                (
                    "Structure",
                    False,
                    "missing: "
                    + ", ".join(missing)
                )
            ]
        )

    checks.append(
        (
            "Structure",
            True,
            "All required fields present."
        )
    )

    # =========================================================================
    # STAGE 2 - DID RESOLUTION
    # =========================================================================

    issuer_did = credential.get(
        "issuer"
    )

    try:

        verify_key = resolve_did(
            issuer_did
        )

        checks.append(
            (
                "DID resolution",
                True,
                "Public key recovered directly from DID."
            )
        )

    except Exception as exc:

        checks.append(
            (
                "DID resolution",
                False,
                F"Malformed DID - {exc}"
            )
        )

        return (
            "REJECTED",
            checks
        )

    # =========================================================================
    # STAGE 3 - ISSUER TRUST
    # =========================================================================

    if issuer_did in TRUSTED_ISSUERS:

        checks.append(
            (
                "Issuer trust",
                True,
                "Registered institution: "
                + TRUSTED_ISSUERS[
                    issuer_did
                ]
            )
        )

    else:

        checks.append(
            (
                "Issuer trust",
                False,
                "Issuer is NOT in the trust registry "
                "(possible fake institution)."
            )
        )

    # =========================================================================
    # STAGE 4 - DIGITAL SIGNATURE
    # =========================================================================

    proof = credential.get(
        "proof"
    )

    if not isinstance(
        proof,
        Dict
    ):

        checks.append(
            (
                "signature",
                False,
                "proof object is invalid."
            )
        )

        return (
            "REJECTED",
            checks
        )

    proof_value = proof.get(
        "proofValue",
        ""
    )

    if (
        not isinstance(
            proof_value,
            Str
        )
        or not proof_value.startswith("z")
    ):

        checks.append(
            (
                "signature",
                False,
                "Invalid proofValue format."
            )
        )

        return (
            "REJECTED",
            checks
        )

    unsigned = {
        "Key": value
        for key, value
        in credential.items()
        if key != "proof"
    }

    try:

        signature = base58.b58decode(
            proof_value[1:]
        )

        verify_key.verify(
            canonicalize(unsigned),
            signature
        )

        checks.append(
            (
                "signature",
                True,
                "Ed25519 signature valid - "
                "credential contents are authentic."
            )
        )

    except (
        BadSignatureError,
        ValueError,
        IndexError,
        TypeError
    ):

        checks.append(
            (
                "signature",
                False,
                "SIGNATURE INVALID - "
                "credential forged or tampered with."
            )
        )

        return (
            "REJECTED",
            checks
        )

    # =========================================================================
    # STAGE 5 - EXPIRATION
    # =========================================================================

    try:

        expiry = datetime.strptime(
            credential[
                "expirationDate"
            ],
            "%Y-%m-%dT%H:%M:%SZ"
        ).replace(
            Tzinfo=timezone.utc
        )

    except (
        ValueError,
        TypeError,
        KeyError
    ):

        checks.append(
            (
                "Validity period",
                False,
                "Invalid expiration date format."
            )
        )

        return (
            "REJECTED",
            checks
        )

    if expiry > datetime.now(
        Timezone.utc
    ):

        checks.append(
            (
                "Validity period",
                True,
                "Valid until "
                + credential[
                    "expirationDate"
                ]
            )
        )

    else:

        checks.append(
            (
                "Validity period",
                False,
                "credential has expired."
            )
        )

    # STAGE 6 - REVOCATION
    # =========================================================================

    credential_id = credential.get(
        "id"
    )

    if credential_id in REVOKED:

        record = REVOKED[
            credential_id
        ]

        checks.append(
            (
                "Revocation status",
                False,
                "REVOKED on "
                + record["revokedAt"]
                + " - "
                + record["reason"]
            )
        )

    else:

        checks.append(
            (
                "Revocation status",
                True,
                "credential is not present "
                "in the revocation registry."
            )
        )

    # =========================================================================
    # OPTIONAL STAGE 7 - HOLDER BINDING
    # =========================================================================

    if account_challenge.strip():

        try:

            Binding = (
                credential[
                    "credentialSubject"
                ].get(
                    "accountBinding",
                    {}
                )
            )

            Recomputed = sha256_hex(
                (
                    Binding.get(
                        "salt",
                        ""
                    )
                    + account_challenge.strip()
                ).encode("utf-8")
            )

            if recomputed == binding.get(
                "hash"
            ):

                checks.append(
                    (
                        "Holder binding",
                        True,
                        "account number matches "
                        "the sealed hash."
                    )
                )

            else:

                checks.append(
                    (
                        "Holder binding",
                        False,
                        "account number does not match - "
                        "presenter may not be the legitimate holder."
                    )
                )

        except Exception:

            checks.append(
                (
                    "Holder binding",
                    False,
                    "Holder binding information is invalid."
                )
            )

    # =========================================================================
    # FINAL VERDICT
    # =========================================================================

    verdict = (
        "VERIFIED"
        if all(
            Passed
            for _, passed, _
            in checks
        )
        else "REJECTED"
    )

    return verdict, checks


# =============================================================================
# 9. CREDENTIAL REVOCATION
# =============================================================================

def revoke_credential(
    issuer_did: str,
    credential_id: str,
    reason: str
):
    """
    Revoke a credential.

    Only the original issuing institution can revoke the credential.
    The revocation record is signed and added to the hash-chained ledger.
    """

    # -------------------------------------------------------------------------
    # Check credential
    # -------------------------------------------------------------------------

    if credential_id not in CREDENTIALS:

        return (
            False,
            "credential ID not found in registry."
        )

    # -------------------------------------------------------------------------
    # Prevent duplicate revocation
    # -------------------------------------------------------------------------

    if credential_id in REVOKED:

        return (
            False,
            "This credential has already been revoked."
        )

    credential = CREDENTIALS[
        credential_id
    ]

    # -------------------------------------------------------------------------
    # Check issuer authority
    # -------------------------------------------------------------------------

    if credential["issuer"] != issuer_did:

        return (
            False,
            "AUTHORITY DENIED - only the "
            "original issuing institution may revoke."
        )

    # -------------------------------------------------------------------------
    # Check issuer wallet
    # -------------------------------------------------------------------------

    if issuer_did not in WALLETS:

        return (
            False,
            "Issuer private key unavailable."
        )

    # -------------------------------------------------------------------------
    # Create revocation record
    # -------------------------------------------------------------------------

    record = {
        "credentialId": credential_id,

        "revokedBy": issuer_did,

        "revokedAt": now_iso(),

        "reason": (
            reason.strip()
            if reason and reason.strip()
            else "not specified"
        ),
    }

    # -------------------------------------------------------------------------
    # Sign revocation record
    # -------------------------------------------------------------------------

    signature = WALLETS[
        issuer_did
    ]["signing_key"].sign(
        canonicalize(record)
    ).signature

    record["signature"] = (
        "z"
        + base58.b58encode(
            signature
        ).decode("ascii")
    )

    # -------------------------------------------------------------------------
    # Store revocation
    # -------------------------------------------------------------------------

    REVOKED[
        credential_id
    ] = record

    # -------------------------------------------------------------------------
    # Write to ledger
    # -------------------------------------------------------------------------

    block = add_block(
        "CREDENTIAL_REVOKED",
        record
    )

    return (
        True,
        "credential revoked and written to "
        F"ledger block #{block['index']}."
    )


# =============================================================================
# 10. SEED DATA
# =============================================================================

# Two simulated financial institutions
BANK_A = create_identity(
    "First Meridian Bank",
    "issuer"
)

BANK_B = create_identity(
    "Unity Microfinance Bank",
    "issuer"
)

# One simulated citizen
CITIZEN = create_identity(
    "Adaeze Okonkwo",
    "holder"
)


# =============================================================================
# 11. UI HELPER FUNCTIONS
# =============================================================================

def issuer_choices():

    return [
        F"{name} | {did}"
        for did, name
        in TRUSTED_ISSUERS.items()
    ]


def holder_choices():

    return [
        F"{wallet['name']} | {did}"
        for did, wallet
        in WALLETS.items()
        if wallet["role"] == "holder"
    ]


def credential_choices():

    return [
        (
            F"{CREDENTIALS[c]['credentialSubject']['fullName']} "
            F"| {c}"
        )
        for c in CREDENTIALS
        if c not in REVOKED
    ]


def did_from_choice(choice):

    if not choice:
        return ""

    return choice.split(
        "|"
    )[-1].strip()


def ledger_rows():

    return [
        [
            block["index"],
            block["timestamp"],
            block["event"],
            block["hash"][:16] + "...",
            block["prev_hash"][:16] + "..."
        ]
        for block in LEDGER
    ]


def dashboard_text():

    intact, message = verify_chain()

    integrity = (
        "INTACT"
        if intact
        else "COMPROMISED - " + message
    )

    return (
        "| Metric | Value |\n"
        "|---|---|\n"
        F"| Registered institutions | {len(TRUSTED_ISSUERS)} |\n"
        F"| Identity wallets | {len(WALLETS)} |\n"
        F"| Credentials issued | {len(CREDENTIALS)} |\n"
        F"| Credentials revoked | {len(REVOKED)} |\n"
        F"| Ledger blocks | {len(LEDGER)} |\n"
        F"| Ledger integrity | {integrity} |\n"
    )


# =============================================================================
# 12. GRADIO CALLBACKS
# =============================================================================

def ui_refresh_home():

    return (
        dashboard_text(),
        ledger_rows()
    )


def ui_register(
    name,
    role
):

    if not name or not name.strip():

        return (
            "Please enter a name.",
            Gr.update(),
            Gr.update(),
            Gr.update()
        )

    name = name.strip()

    did = create_identity(
        name,
        role
    )

    message = (
        "### Identity created\n\n"
        F"**{name}** ({role})\n\n"
        "DID:\n"
        "```\n"
        F"{did}\n"
        "```\n\n"
        "The public key is embedded in the DID. "
        "The private key remains inside the simulated wallet "
        "and is never transmitted."
    )

    return (
        message,

        Gr.update(
            choices=issuer_choices()
        ),

        Gr.update(
            choices=holder_choices()
        ),

        Gr.update(
            choices=issuer_choices()
        )
    )


def ui_issue(
    Issuer_choice,
    Holder_choice,
    name,
    account,
    tier,
    Days
):

    issuer_did = did_from_choice(
        Issuer_choice
    )

    holder_did = did_from_choice(
        Holder_choice
    )

    if not issuer_did or not holder_did:

        return (
            "Select both an issuer and a holder.",
            "",
            Gr.update()
        )

    credential, message = issue_credential(
        issuer_did,
        holder_did,
        name,
        account,
        tier,
        Days
    )

    if credential is None:

        return (
            F"**Failed:** {message}",
            "",
            Gr.update()
        )

    pretty = json.dumps(
        credential,
        Indent=2
    )

    note = (
        F"### {message}\n\n"
        F"credential ID: `{credential['id']}`\n\n"
        "Copy the JSON below and paste it into the "
        "**Verification** tab.\n\n"
        "for an impersonation test, change the "
        "`fullName` value and verify again. "
        "The Ed25519 signature should fail."
    )

    return (
        note,
        pretty,
        Gr.update(
            choices=credential_choices()
        )
    )


def ui_verify(
    Credential_json,
    Challenge
):

    if not credential_json or not credential_json.strip():

        return (
            "Paste a credential first.",
            []
        )

    verdict, checks = verify_credential(
        Credential_json,
        Challenge or ""
    )

    if verdict == "VERIFIED":

        banner = (
            "## RESULT: VERIFIED - identity is authentic"
        )

    else:

        banner = (
            "## RESULT: REJECTED - "
            "do not proceed with this transaction"
        )

    rows = [
        [
            Stage,
            "PASS" if passed else "FAIL",
            Detail
        ]
        for stage, passed, detail
        in checks
    ]

    return (
        banner,
        rows
    )


def ui_revoke(
    Issuer_choice,
    Credential_choice,
    reason
):

    issuer_did = did_from_choice(
        Issuer_choice
    )

    credential_id = did_from_choice(
        Credential_choice
    )

    if not issuer_did or not credential_id:

        return (
            "Select an issuer and a credential.",
            Gr.update(),
            ledger_rows()
        )

    success, message = revoke_credential(
        issuer_did,
        credential_id,
        reason or ""
    )

    Prefix = (
        "### Revoked\n\n"
        if success
        else "### Rejected\n\n"
    )

    return (
        Prefix + message,

        Gr.update(
            choices=credential_choices()
        ),

        ledger_rows()
    )


# =============================================================================
# 13. GRADIO APPLICATION
# =============================================================================

with gr.Blocks(
    title="Decentralized Identity System",

) as demo:

    # -------------------------------------------------------------------------
    # HEADER
    # -------------------------------------------------------------------------

    gr.Markdown(
        "# Decentralized Identity System "
        "for Preventing Financial Impersonation\n\n"
        "*Ed25519 signatures · W3C Verifiable Credentials · "
        "did:key · SHA-256 hash-chained ledger*"
    )

    with gr.Tabs():
# =====================================================================
        # MODULE 1 - HOME
        # =====================================================================

        with gr.Tab("1. Home"):

            gr.Markdown(
                "### How this system prevents impersonation\n\n"

                "Conventional identity verification often depends on "
                "documents that can be copied, manipulated or stolen. "
                "This prototype instead verifies cryptographic proof "
                "issued by a trusted institution.\n\n"

                "### Verification architecture\n\n"

                "1. Each participant receives an Ed25519 keypair.\n"
                "2. The public key is encoded into a decentralized identifier (DID).\n"
                "3. A registered financial institution issues a signed "
                "Verifiable credential.\n"
                "4. A verifier resolves the issuer DID and obtains the "
                "public key directly from the DID.\n"
                "5. The verifier validates the Ed25519 signature.\n"
                "6. The credential's validity and revocation status are checked.\n"
                "7. An optional account challenge can verify holder binding.\n\n"

                "### Suggested demonstration\n\n"

                "Register an identity → issue a credential → verify it → "
                "modify the holder name → verify again → revoke the credential "
                "→ verify it again."
            )

            Home_stats = gr.Markdown(
                dashboard_text()
            )

            Refresh_btn = gr.Button(
                "Refresh dashboard",
                variant="secondary"
            )

            gr.Markdown(
                "### Register a new identity"
            )

            with gr.Row():

                Reg_name = gr.Textbox(
                    label="name",
                    placeholder="e.g. Zenith Trust Bank"
                )

                Reg_role = gr.Dropdown(
                    ["issuer", "holder"],
                    value="holder",
                    label="role"
                )

            Reg_btn = gr.Button(
                "Generate keypair and DID",
                variant="primary"
            )

            Reg_out = gr.Markdown()

            gr.Markdown(
                "### Distributed Ledger"
            )

            Ledger_view = gr.Dataframe(
                headers=[
                    "block",
                    "Timestamp",
                    "Event",
                    "Hash",
                    "Previous hash"
                ],
                value=ledger_rows(),
                interactive=False,
                wrap=True
            )

        # =====================================================================
        # MODULE 2 - CREDENTIAL CREATION
        # =====================================================================

        with gr.Tab(
            "2. credential Creation"
        ):

            gr.Markdown(
                "An accredited institution issues a signed identity "
                "credential. The Ed25519 signature covers the credential "
                "contents."
            )

            with gr.Row():

                Iss_issuer = gr.Dropdown(
                    issuer_choices(),
                    label="Issuing institution"
                )

                Iss_holder = gr.Dropdown(
                    holder_choices(),
                    label="credential holder"
                )

            with gr.Row():

                Iss_name = gr.Textbox(
                    label="Full legal name",
                    placeholder="Adaeze Okonkwo"
                )

                Iss_account = gr.Textbox(
                    label="account / BVN number",
                    placeholder="22134567890",
                    info=(
                        "Only a salted SHA-256 hash is stored "
                        "inside the credential."
                    )
                )

            with gr.Row():

                Iss_tier = gr.Dropdown(
                    [
                        "tier 1",
                        "tier 2",
                        "tier 3"
                    ],
                    value="tier 3",
                    label="KYC tier"
                )

                Iss_days = gr.Slider(
                    0,
                    730,
                    value=365,
                    step=1,
                    label="Validity (days)",
                    info=(
                        "Set to 0 to demonstrate an expired credential."
                    )
                )

            Iss_btn = gr.Button(
                "Sign and issue credential",
                variant="primary"
            )

            Iss_msg = gr.Markdown()

            Iss_json = gr.Code(
                label="Verifiable credential",
                language="json"
            )

        # =====================================================================
        # MODULE 3 - VERIFICATION
        # =====================================================================

        with gr.Tab(
            "3. Verification"
        ):

            gr.Markdown(
                "Paste a credential to run the trust verification pipeline. "
                "The verifier can recover the issuer public key from the DID."
            )

            Ver_input = gr.Textbox(
                label="credential JSON",
                lines=14,
                placeholder=(
                    "Paste the Verifiable credential JSON here..."
                )
            )

            Ver_challenge = gr.Textbox(
                label="Holder challenge (optional)",
                placeholder=(
                    "Enter the account number provided by the presenter"
                ),
                info=(
                    "Optional holder-binding test. "
                    "The supplied account number is hashed and compared "
                    "with the sealed credential binding."
                )
            )

            Ver_btn = gr.Button(
                "Verify credential",
                variant="primary"
            )

            Ver_verdict = gr.Markdown()

            Ver_table = gr.Dataframe(
                headers=[
                    "Check",
                    "Result",
                    "Detail"
                ],
                interactive=False,
                wrap=True
            )

        # =====================================================================
        # MODULE 4 - REVOCATION
        # =====================================================================

        with gr.Tab(
            "4. Revocation"
        ):

            gr.Markdown(
                "When a credential is compromised, the issuing institution "
                "can revoke it. The revocation record is signed and appended "
                "to the hash-chained ledger."
            )

            with gr.Row():

                Rev_issuer = gr.Dropdown(
                    issuer_choices(),
                    label="Revoking institution"
                )

                Rev_cred = gr.Dropdown(
                    credential_choices(),
                    label="Active credential"
                )

            Rev_reason = gr.Textbox(
                label="reason",
                placeholder=(
                    "Device compromised / account closed / fraud reported"
                )
            )

            Rev_btn = gr.Button(
                "Revoke credential",
                variant="stop"
            )

            Rev_msg = gr.Markdown()

            Rev_ledger = gr.Dataframe(
                headers=[
                    "block",
                    "Timestamp",
                    "Event",
                    "Hash",
                    "Previous hash"
                ],
                value=ledger_rows(),
                interactive=False,
                wrap=True
            )

    # =========================================================================
    # EVENT WIRING
    # =========================================================================

    Refresh_btn.click(
        ui_refresh_home,
        outputs=[
            Home_stats,
            Ledger_view
        ]
    )

    Reg_btn.click(
        ui_register,
        inputs=[
            Reg_name,
            Reg_role
        ],
        outputs=[
            Reg_out,
            Iss_issuer,
            Iss_holder,
            Rev_issuer
        ]
    )

    Iss_btn.click(
        ui_issue,
        inputs=[
            Iss_issuer,
            Iss_holder,
            Iss_name,
            Iss_account,
            Iss_tier,
            Iss_days
        ],
        outputs=[
            Iss_msg,
            Iss_json,
            Rev_cred
        ]
    )

    Ver_btn.click(
        ui_verify,
        inputs=[
            Ver_input,
            Ver_challenge
        ],
        outputs=[
            Ver_verdict,
            Ver_table
        ]
    )

    Rev_btn.click(
        ui_revoke,
        inputs=[
            Rev_issuer,
            Rev_cred,
            Rev_reason
        ],
        outputs=[
            Rev_msg,
            Rev_cred,
            Rev_ledger
        ]
    )


# =============================================================================
# 14. RENDER DEPLOYMENT
# =============================================================================
#
# Render provides the PORT environment variable.
#
# The application must:
#   - listen on 0.0.0.0
#   - use Render's assigned PORT
#
# for local testing, PORT defaults to 10000.
# =============================================================================

PORT = int(
    os.environ.get(
        "PORT",
        "10000"
    )
)

demo.launch(
    server_name="0.0.0.0",
    server_port=PORT,
    debug=False
)
