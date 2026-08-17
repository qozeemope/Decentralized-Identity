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
#   2. Credential Creation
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

Import os
Import json
Import hashlib
Import secrets
Import uuid
Import base58

From datetime import datetime, timedelta, timezone

From nacl.signing import SigningKey, VerifyKey
From nacl.exceptions import BadSignatureError

Import gradio as gr


# =============================================================================
# 2. CORE UTILITIES
# =============================================================================

Def now_iso():
    “””Return the current UTC timestamp in ISO-8601 format.”””
    Return datetime.now(timezone.utc).strftime(“%Y-%m-%dT%H:%M:%SZ”)


Def canonicalize(obj):
    “””
    Deterministic JSON serialization.

    Signing and verification must operate on byte-for-byte identical data.
    Therefore:
      - dictionary keys are sorted
      - unnecessary whitespace is removed
    “””
    Return json.dumps(
        Obj,
        Sort_keys=True,
        Separators=(“,”, “:”)
    ).encode(“utf-8”)


Def sha256_hex(data: bytes) -> str:
    “””Return SHA-256 hash as hexadecimal.”””
    Return hashlib.sha256(data).hexdigest()


# =============================================================================
# 3. DECENTRALIZED IDENTIFIERS – did:key
# =============================================================================

# Multicodec prefix for Ed25519 public keys.
ED25519_MULTICODEC = b”\xed\x01”


Def public_key_to_did(verify_key: VerifyKey) -> str:
    “””
    Convert an Ed25519 public key into a did:key identifier.

    Format:

        Did:key:z + base58btc(multicodec_prefix + public_key)
    “””
    Payload = ED25519_MULTICODEC + bytes(verify_key)

    Return (
        “did:key:z”
        + base58.b58encode(payload).decode(“ascii”)
    )


Def resolve_did(did: str) -> VerifyKey:
    “””
    Resolve a did:key by extracting the Ed25519 public key
    Directly from the DID.

    No external DID registry is required.
    “””
    If not isinstance(did, str):
        Raise ValueError(“DID must be a string.”)

    If not did.startswith(“did:key:z”):
        Raise ValueError(
            “Unsupported DID method. Expected did:key.”
        )

    Encoded = did[len(“did:key:z”):]

    If not encoded:
        Raise ValueError(“DID contains no encoded key.”)

    Try:
        Payload = base58.b58decode(encoded)
    Except Exception as exc:
        Raise ValueError(
            F”Invalid Base58 encoding: {exc}”
        )

    If len(payload) != 34:
        Raise ValueError(
            “Invalid Ed25519 did:key length.”
        )

    If payload[:2] != ED25519_MULTICODEC:
        Raise ValueError(
            “DID does not contain an Ed25519 public key.”
        )

    Try:
        Return VerifyKey(payload[2:])
    Except Exception as exc:
        Raise ValueError(
            F”Invalid Ed25519 public key: {exc}”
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
# For this academic prototype, these are kept in memory.
# =============================================================================

WALLETS = {}
TRUSTED_ISSUERS = {}
CREDENTIALS = {}
REVOKED = {}
LEDGER = []


# =============================================================================
# 5. HASH-CHAINED LEDGER
# =============================================================================

Def add_block(event: str, data: dict) -> dict:
    “””
    Add an event to the simulated append-only ledger.

    Every block contains:
      - its index
      - timestamp
      - event type
      - event data
      - previous block hash
      - its own SHA-256 hash

    Therefore, modifying an earlier block breaks the chain.
    “””

    Previous_hash = (
        LEDGER[-1][“hash”]
        If LEDGER
        Else “0” * 64
    )

    Block = {
        “index”: len(LEDGER),
        “timestamp”: now_iso(),
        “event”: event,
        “data”: data,
        “prev_hash”: previous_hash,
    }

    Block[“hash”] = sha256_hex(
        Canonicalize(block)
    )

    LEDGER.append(block)

    Return block


Def verify_chain():
    “””
    Recalculate every block hash and previous-hash link.
    “””

    For i, block in enumerate(LEDGER):

        # Reconstruct block without its stored hash.
        Body = {
            Key: value
            For key, value in block.items()
            If key != “hash”
        }

        Calculated_hash = sha256_hex(
            Canonicalize(body)
        )

        If block[“hash”] != calculated_hash:
            Return (
                False,
                F”Block {i} content was altered.”
            )

        Expected_previous = (
            LEDGER[i – 1][“hash”]
            If i > 0
            Else “0” * 64
        )

        If block[“prev_hash”] != expected_previous:
            Return (
                False,
                F”Block {i} chain link is broken.”
            )

    Return True, “Chain intact.”


# =============================================================================
# 6. IDENTITY CREATION
# =============================================================================

Def create_identity(name: str, role: str) -> str:
    “””
    Generate an Ed25519 key pair and derive the DID from the public key.
    “””

    Signing_key = SigningKey.generate()

    Did = public_key_to_did(
        Signing_key.verify_key
    )

    WALLETS[did] = {
        “name”: name,
        “role”: role,
        “signing_key”: signing_key,
    }

    # Issuers must be registered in the trust registry.
    If role == “issuer”:

        TRUSTED_ISSUERS[did] = name

        Add_block(
            “ISSUER_ONBOARDED”,
            {
                “did”: did,
                “institution”: name,
            }
        )

    Return did


# =============================================================================
# 7. CREDENTIAL CREATION
# =============================================================================

Def issue_credential(
    Issuer_did,
    Holder_did,
    Full_name,
    Account_number,
    Tier,
    Valid_days
):
    “””
    Issue a cryptographically signed Verifiable Credential.

    Security properties:

    1. Only registered issuers can issue credentials.
    2. The credential is digitally signed using Ed25519.
    3. The account number is not stored directly.
    4. A salted SHA-256 hash binds the credential to the account.
    5. Any modification of signed fields invalidates the signature.
    “””

    # -------------------------------------------------------------------------
    # Validate issuer
    # -------------------------------------------------------------------------

    If issuer_did not in WALLETS:
        Return None, “Unknown issuer DID.”

    If issuer_did not in TRUSTED_ISSUERS:
        Return (
            None,
            “That DID is not a registered financial institution.”
        )

    # -------------------------------------------------------------------------
    # Validate holder
    # -------------------------------------------------------------------------

    If holder_did not in WALLETS:
        Return None, “Unknown holder DID.”

    If WALLETS[holder_did][“role”] != “holder”:
        Return None, “Selected identity is not a holder.”

    # -------------------------------------------------------------------------
    # Validate information
    # -------------------------------------------------------------------------

    If not full_name or not full_name.strip():
        Return None, “Full name is required.”

    If not account_number or not account_number.strip():
        Return None, “Account / BVN number is required.”

    Try:
        Valid_days = int(valid_days)
    Except (TypeError, ValueError):
        Return None, “Validity period must be a number.”

    If valid_days < 0:
        Return None, “Validity period cannot be negative.”

    # -------------------------------------------------------------------------
    # Account binding
    # -------------------------------------------------------------------------

    Salt = secrets.token_hex(16)

    Binding_hash = sha256_hex(
        (
            Salt
            + account_number.strip()
        ).encode(“utf-8”)
    )

    # -------------------------------------------------------------------------
    # Validity period
    # -------------------------------------------------------------------------

    Issued = datetime.now(timezone.utc)

    Expires = (
        Issued
        + timedelta(days=valid_days)
    )

    # -------------------------------------------------------------------------
    # Build credential
    # -------------------------------------------------------------------------

    Credential = {
        “@context”: [
            https://www.w3.org/2018/credentials/v1,
            https://w3id.org/security/suites/ed25519-2020/v1,
        ],

        “id”: (
            “urn:uuid:”
            + str(uuid.uuid4())
        ),

        “type”: [
            “VerifiableCredential”,
            “FinancialIdentityCredential”,
        ],

        “issuer”: issuer_did,

        “issuanceDate”: issued.strftime(
            “%Y-%m-%dT%H:%M:%SZ”
        ),

        “expirationDate”: expires.strftime(
            “%Y-%m-%dT%H:%M:%SZ”
        ),

        “credentialSubject”: {
            “id”: holder_did,

            “fullName”: full_name.strip(),

            “accountTier”: tier,

            “institution”: TRUSTED_ISSUERS[
                Issuer_did
            ],

            “accountBinding”: {
                “algorithm”: “SHA-256”,
                “salt”: salt,
                “hash”: binding_hash,
            },
        },
    }

    # -------------------------------------------------------------------------
    # Sign credential
    # -------------------------------------------------------------------------

    Signing_key = WALLETS[
        Issuer_did
    ][“signing_key”]

    Signature = signing_key.sign(
        Canonicalize(credential)
    ).signature

    # -------------------------------------------------------------------------
    # Attach proof
    # -------------------------------------------------------------------------

    Credential[“proof”] = {
        “type”: “Ed25519Signature2020”,

        “created”: now_iso(),

        “verificationMethod”: (
            Issuer_did
            + “#key-1”
        ),

        “proofPurpose”: “assertionMethod”,

        “proofValue”: (
            “z”
            + base58.b58encode(
                Signature
            ).decode(“ascii”)
        ),
    }

    # -------------------------------------------------------------------------
    # Store credential
    # -------------------------------------------------------------------------

    Credential_id = credential[“id”]

    CREDENTIALS[
        Credential_id
    ] = credential

    # -------------------------------------------------------------------------
    # Record issuance on ledger
    # -------------------------------------------------------------------------

    Add_block(
        “CREDENTIAL_ISSUED”,
        {
            “credential_id”: credential_id,
            “issuer”: issuer_did,
            “subject”: holder_did,
            “credential_hash”: sha256_hex(
                Canonicalize(credential)
            ),
        }
    )

    Return (
        Credential,
        “Credential issued and signed successfully.”
    )


# =============================================================================
# 8. CREDENTIAL VERIFICATION
# =============================================================================

Def verify_credential(
    Credential_json: str,
    Account_challenge: str = “”
):
    “””
    Six-stage credential verification pipeline.

    Stage 1 – Structural integrity
    Stage 2 – DID resolution
    Stage 3 – Issuer trust
    Stage 4 – Digital signature
    Stage 5 – Validity period
    Stage 6 – Revocation status

    Optional:
    Stage 7 – Holder/account binding
    “””

    Checks = []

    # =========================================================================
    # STAGE 1 – STRUCTURE
    # =========================================================================

    Try:
        Credential = json.loads(
            Credential_json
        )

    Except Exception as exc:

        Return (
            “REJECTED”,
            [
                (
                    “Structure”,
                    False,
                    F”Not valid JSON: {exc}”
                )
            ]
        )

    If not isinstance(
        Credential,
        Dict
    ):
        Return (
            “REJECTED”,
            [
                (
                    “Structure”,
                    False,
                    “Credential must be a JSON object.”
                )
            ]
        )

    Required_fields = [
        “id”,
        “issuer”,
        “credentialSubject”,
        “proof”,
        “expirationDate”,
    ]

    Missing = [
        Field
        For field in required_fields
        If field not in credential
    ]

    If missing:

        Return (
            “REJECTED”,
            [
                (
                    “Structure”,
                    False,
                    “Missing: “
                    + “, “.join(missing)
                )
            ]
        )

    Checks.append(
        (
            “Structure”,
            True,
            “All required fields present.”
        )
    )

    # =========================================================================
    # STAGE 2 – DID RESOLUTION
    # =========================================================================

    Issuer_did = credential.get(
        “issuer”
    )

    Try:

        Verify_key = resolve_did(
            Issuer_did
        )

        Checks.append(
            (
                “DID resolution”,
                True,
                “Public key recovered directly from DID.”
            )
        )

    Except Exception as exc:

        Checks.append(
            (
                “DID resolution”,
                False,
                F”Malformed DID – {exc}”
            )
        )

        Return (
            “REJECTED”,
            Checks
        )

    # =========================================================================
    # STAGE 3 – ISSUER TRUST
    # =========================================================================

    If issuer_did in TRUSTED_ISSUERS:

        Checks.append(
            (
                “Issuer trust”,
                True,
                “Registered institution: “
                + TRUSTED_ISSUERS[
                    Issuer_did
                ]
            )
        )

    Else:

        Checks.append(
            (
                “Issuer trust”,
                False,
                “Issuer is NOT in the trust registry “
                “(possible fake institution).”
            )
        )

    # =========================================================================
    # STAGE 4 – DIGITAL SIGNATURE
    # =========================================================================

    Proof = credential.get(
        “proof”
    )

    If not isinstance(
        Proof,
        Dict
    ):

        Checks.append(
            (
                “Signature”,
                False,
                “Proof object is invalid.”
            )
        )

        Return (
            “REJECTED”,
            Checks
        )

    Proof_value = proof.get(
        “proofValue”,
        “”
    )

    If (
        Not isinstance(
            Proof_value,
            Str
        )
        Or not proof_value.startswith(“z”)
    ):

        Checks.append(
            (
                “Signature”,
                False,
                “Invalid proofValue format.”
            )
        )

        Return (
            “REJECTED”,
            Checks
        )

    Unsigned = {
        Key: value
        For key, value
        In credential.items()
        If key != “proof”
    }

    Try:

        Signature = base58.b58decode(
            Proof_value[1:]
        )

        Verify_key.verify(
            Canonicalize(unsigned),
            Signature
        )

        Checks.append(
            (
                “Signature”,
                True,
                “Ed25519 signature valid – “
                “credential contents are authentic.”
            )
        )

    Except (
        BadSignatureError,
        ValueError,
        IndexError,
        TypeError
    ):

        Checks.append(
            (
                “Signature”,
                False,
                “SIGNATURE INVALID – “
                “credential forged or tampered with.”
            )
        )

        Return (
            “REJECTED”,
            Checks
        )

    # =========================================================================
    # STAGE 5 – EXPIRATION
    # =========================================================================

    Try:

        Expiry = datetime.strptime(
            Credential[
                “expirationDate”
            ],
            “%Y-%m-%dT%H:%M:%SZ”
        ).replace(
            Tzinfo=timezone.utc
        )

    Except (
        ValueError,
        TypeError,
        KeyError
    ):

        Checks.append(
            (
                “Validity period”,
                False,
                “Invalid expiration date format.”
            )
        )

        Return (
            “REJECTED”,
            Checks
        )

    If expiry > datetime.now(
        Timezone.utc
    ):

        Checks.append(
            (
                “Validity period”,
                True,
                “Valid until “
                + credential[
                    “expirationDate”
                ]
            )
        )

    Else:

        Checks.append(
            (
                “Validity period”,
                False,
                “Credential has expired.”
            )
        )

    STAGE 6 – REVOCATION
    # =========================================================================

    Credential_id = credential.get(
        “id”
    )

    If credential_id in REVOKED:

        Record = REVOKED[
            Credential_id
        ]

        Checks.append(
            (
                “Revocation status”,
                False,
                “REVOKED on “
                + record[“revokedAt”]
                + “ – “
                + record[“reason”]
            )
        )

    Else:

        Checks.append(
            (
                “Revocation status”,
                True,
                “Credential is not present “
                “in the revocation registry.”
            )
        )

    # =========================================================================
    # OPTIONAL STAGE 7 – HOLDER BINDING
    # =========================================================================

    If account_challenge.strip():

        Try:

            Binding = (
                Credential[
                    “credentialSubject”
                ].get(
                    “accountBinding”,
                    {}
                )
            )

            Recomputed = sha256_hex(
                (
                    Binding.get(
                        “salt”,
                        “”
                    )
                    + account_challenge.strip()
                ).encode(“utf-8”)
            )

            If recomputed == binding.get(
                “hash”
            ):

                Checks.append(
                    (
                        “Holder binding”,
                        True,
                        “Account number matches “
                        “the sealed hash.”
                    )
                )

            Else:

                Checks.append(
                    (
                        “Holder binding”,
                        False,
                        “Account number does not match – “
                        “presenter may not be the legitimate holder.”
                    )
                )

        Except Exception:

            Checks.append(
                (
                    “Holder binding”,
                    False,
                    “Holder binding information is invalid.”
                )
            )

    # =========================================================================
    # FINAL VERDICT
    # =========================================================================

    Verdict = (
        “VERIFIED”
        If all(
            Passed
            For _, passed, _
            In checks
        )
        Else “REJECTED”
    )

    Return verdict, checks


# =============================================================================
# 9. CREDENTIAL REVOCATION
# =============================================================================

Def revoke_credential(
    Issuer_did: str,
    Credential_id: str,
    Reason: str
):
    “””
    Revoke a credential.

    Only the original issuing institution can revoke the credential.
    The revocation record is signed and added to the hash-chained ledger.
    “””

    # -------------------------------------------------------------------------
    # Check credential
    # -------------------------------------------------------------------------

    If credential_id not in CREDENTIALS:

        Return (
            False,
            “Credential ID not found in registry.”
        )

    # -------------------------------------------------------------------------
    # Prevent duplicate revocation
    # -------------------------------------------------------------------------

    If credential_id in REVOKED:

        Return (
            False,
            “This credential has already been revoked.”
        )

    Credential = CREDENTIALS[
        Credential_id
    ]

    # -------------------------------------------------------------------------
    # Check issuer authority
    # -------------------------------------------------------------------------

    If credential[“issuer”] != issuer_did:

        Return (
            False,
            “AUTHORITY DENIED – only the “
            “original issuing institution may revoke.”
        )

    # -------------------------------------------------------------------------
    # Check issuer wallet
    # -------------------------------------------------------------------------

    If issuer_did not in WALLETS:

        Return (
            False,
            “Issuer private key unavailable.”
        )

    # -------------------------------------------------------------------------
    # Create revocation record
    # -------------------------------------------------------------------------

    Record = {
        “credentialId”: credential_id,

        “revokedBy”: issuer_did,

        “revokedAt”: now_iso(),

        “reason”: (
            Reason.strip()
            If reason and reason.strip()
            Else “Not specified”
        ),
    }

    # -------------------------------------------------------------------------
    # Sign revocation record
    # -------------------------------------------------------------------------

    Signature = WALLETS[
        Issuer_did
    ][“signing_key”].sign(
        Canonicalize(record)
    ).signature

    Record[“signature”] = (
        “z”
        + base58.b58encode(
            Signature
        ).decode(“ascii”)
    )

    # -------------------------------------------------------------------------
    # Store revocation
    # -------------------------------------------------------------------------

    REVOKED[
        Credential_id
    ] = record

    # -------------------------------------------------------------------------
    # Write to ledger
    # -------------------------------------------------------------------------

    Block = add_block(
        “CREDENTIAL_REVOKED”,
        Record
    )

    Return (
        True,
        “Credential revoked and written to “
        F”ledger block #{block[‘index’]}.”
    )


# =============================================================================
# 10. SEED DATA
# =============================================================================

# Two simulated financial institutions
BANK_A = create_identity(
    “First Meridian Bank”,
    “issuer”
)

BANK_B = create_identity(
    “Unity Microfinance Bank”,
    “issuer”
)

# One simulated citizen
CITIZEN = create_identity(
    “Adaeze Okonkwo”,
    “holder”
)


# =============================================================================
# 11. UI HELPER FUNCTIONS
# =============================================================================

Def issuer_choices():

    Return [
        F”{name} | {did}”
        For did, name
        In TRUSTED_ISSUERS.items()
    ]


Def holder_choices():

    Return [
        F”{wallet[‘name’]} | {did}”
        For did, wallet
        In WALLETS.items()
        If wallet[“role”] == “holder”
    ]


Def credential_choices():

    Return [
        (
            F”{CREDENTIALS[c][‘credentialSubject’][‘fullName’]} “
            F”| {c}”
        )
        For c in CREDENTIALS
        If c not in REVOKED
    ]


Def did_from_choice(choice):

    If not choice:
        Return “”

    Return choice.split(
        “|”
    )[-1].strip()


Def ledger_rows():

    Return [
        [
            Block[“index”],
            Block[“timestamp”],
            Block[“event”],
            Block[“hash”][:16] + “...”,
            Block[“prev_hash”][:16] + “...”
        ]
        For block in LEDGER
    ]


Def dashboard_text():

    Intact, message = verify_chain()

    Integrity = (
        “INTACT”
        If intact
        Else “COMPROMISED – “ + message
    )

    Return (
        “| Metric | Value |\n”
        “|---|---\n”
        F”| Registered institutions | {len(TRUSTED_ISSUERS)} |\n”
        F”| Identity wallets | {len(WALLETS)} |\n”
        F”| Credentials issued | {len(CREDENTIALS)} |\n”
        F”| Credentials revoked | {len(REVOKED)} |\n”
        F”| Ledger blocks | {len(LEDGER)} |\n”
        F”| Ledger integrity | {integrity} |\n”
    )


# =============================================================================
# 12. GRADIO CALLBACKS
# =============================================================================

Def ui_refresh_home():

    Return (
        Dashboard_text(),
        Ledger_rows()
    )


Def ui_register(
    Name,
    Role
):

    If not name or not name.strip():

        Return (
            “Please enter a name.”,
            Gr.update(),
            Gr.update(),
            Gr.update()
        )

    Name = name.strip()

    Did = create_identity(
        Name,
        Role
    )

    Message = (
        “### Identity created\n\n”
        F”**{name}** ({role})\n\n”
        “DID:\n”
        “```\n”
        F”{did}\n”
        “```\n\n”
        “The public key is embedded in the DID. “
        “The private key remains inside the simulated wallet “
        “and is never transmitted.”
    )

    Return (
        Message,

        Gr.update(
            Choices=issuer_choices()
        ),

        Gr.update(
            Choices=holder_choices()
        ),

        Gr.update(
            Choices=issuer_choices()
        )
    )


Def ui_issue(
    Issuer_choice,
    Holder_choice,
    Name,
    Account,
    Tier,
    Days
):

    Issuer_did = did_from_choice(
        Issuer_choice
    )

    Holder_did = did_from_choice(
        Holder_choice
    )

    If not issuer_did or not holder_did:

        Return (
            “Select both an issuer and a holder.”,
            “”,
            Gr.update()
        )

    Credential, message = issue_credential(
        Issuer_did,
        Holder_did,
        Name,
        Account,
        Tier,
        Days
    )

    If credential is None:

        Return (
            F”**Failed:** {message}”,
            “”,
            Gr.update()
        )

    Pretty = json.dumps(
        Credential,
        Indent=2
    )

    Note = (
        F”### {message}\n\n”
        F”Credential ID: `{credential[‘id’]}`\n\n”
        “Copy the JSON below and paste it into the “
        “**Verification** tab.\n\n”
        “For an impersonation test, change the “
        “`fullName` value and verify again. “
        “The Ed25519 signature should fail.”
    )

    Return (
        Note,
        Pretty,
        Gr.update(
            Choices=credential_choices()
        )
    )


Def ui_verify(
    Credential_json,
    Challenge
):

    If not credential_json or not credential_json.strip():

        Return (
            “Paste a credential first.”,
            []
        )

    Verdict, checks = verify_credential(
        Credential_json,
        Challenge or “”
    )

    If verdict == “VERIFIED”:

        Banner = (
            “## RESULT: VERIFIED — identity is authentic”
        )

    Else:

        Banner = (
            “## RESULT: REJECTED — “
            “do not proceed with this transaction”
        )

    Rows = [
        [
            Stage,
            “PASS” if passed else “FAIL”,
            Detail
        ]
        For stage, passed, detail
        In checks
    ]

    Return (
        Banner,
        Rows
    )


Def ui_revoke(
    Issuer_choice,
    Credential_choice,
    Reason
):

    Issuer_did = did_from_choice(
        Issuer_choice
    )

    Credential_id = did_from_choice(
        Credential_choice
    )

    If not issuer_did or not credential_id:

        Return (
            “Select an issuer and a credential.”,
            Gr.update(),
            Ledger_rows()
        )

    Success, message = revoke_credential(
        Issuer_did,
        Credential_id,
        Reason or “”
    )

    Prefix = (
        “### Revoked\n\n”
        If success
        Else “### Rejected\n\n”
    )

    Return (
        Prefix + message,

        Gr.update(
            Choices=credential_choices()
        ),

        Ledger_rows()
    )


# =============================================================================
# 13. GRADIO APPLICATION
# =============================================================================

With gr.Blocks(
    Title=”Decentralized Identity System”,
    Theme=gr.themes.Soft()
) as demo:

    # -------------------------------------------------------------------------
    # HEADER
    # -------------------------------------------------------------------------

    Gr.Markdown(
        “# Decentralized Identity System “
        “for Preventing Financial Impersonation\n\n”
        “*Ed25519 signatures · W3C Verifiable Credentials · “
        “did:key · SHA-256 hash-chained ledger*”
    )

    With gr.Tabs():
# =====================================================================
        # MODULE 1 – HOME
        # =====================================================================

        With gr.Tab(“1. Home”):

            Gr.Markdown(
                “### How this system prevents impersonation\n\n”

                “Conventional identity verification often depends on “
                “documents that can be copied, manipulated or stolen. “
                “This prototype instead verifies cryptographic proof “
                “issued by a trusted institution.\n\n”

                “### Verification architecture\n\n”

                “1. Each participant receives an Ed25519 keypair.\n”
                “2. The public key is encoded into a decentralized identifier (DID).\n”
                “3. A registered financial institution issues a signed “
                “Verifiable Credential.\n”
                “4. A verifier resolves the issuer DID and obtains the “
                “public key directly from the DID.\n”
                “5. The verifier validates the Ed25519 signature.\n”
                “6. The credential’s validity and revocation status are checked.\n”
                “7. An optional account challenge can verify holder binding.\n\n”

                “### Suggested demonstration\n\n”

                “Register an identity → issue a credential → verify it → “
                “modify the holder name → verify again → revoke the credential “
                “→ verify it again.”
            )

            Home_stats = gr.Markdown(
                Dashboard_text()
            )

            Refresh_btn = gr.Button(
                “Refresh dashboard”,
                Variant=”secondary”
            )

            Gr.Markdown(
                “### Register a new identity”
            )

            With gr.Row():

                Reg_name = gr.Textbox(
                    Label=”Name”,
                    Placeholder=”e.g. Zenith Trust Bank”
                )

                Reg_role = gr.Dropdown(
                    [“issuer”, “holder”],
                    Value=”holder”,
                    Label=”Role”
                )

            Reg_btn = gr.Button(
                “Generate keypair and DID”,
                Variant=”primary”
            )

            Reg_out = gr.Markdown()

            Gr.Markdown(
                “### Distributed Ledger”
            )

            Ledger_view = gr.Dataframe(
                Headers=[
                    “Block”,
                    “Timestamp”,
                    “Event”,
                    “Hash”,
                    “Previous hash”
                ],
                Value=ledger_rows(),
                Interactive=False,
                Wrap=True
            )

        # =====================================================================
        # MODULE 2 – CREDENTIAL CREATION
        # =====================================================================

        With gr.Tab(
            “2. Credential Creation”
        ):

            Gr.Markdown(
                “An accredited institution issues a signed identity “
                “credential. The Ed25519 signature covers the credential “
                “contents.”
            )

            With gr.Row():

                Iss_issuer = gr.Dropdown(
                    Issuer_choices(),
                    Label=”Issuing institution”
                )

                Iss_holder = gr.Dropdown(
                    Holder_choices(),
                    Label=”Credential holder”
                )

            With gr.Row():

                Iss_name = gr.Textbox(
                    Label=”Full legal name”,
                    Placeholder=”Adaeze Okonkwo”
                )

                Iss_account = gr.Textbox(
                    Label=”Account / BVN number”,
                    Placeholder=”22134567890”,
                    Info=(
                        “Only a salted SHA-256 hash is stored “
                        “inside the credential.”
                    )
                )

            With gr.Row():

                Iss_tier = gr.Dropdown(
                    [
                        “Tier 1”,
                        “Tier 2”,
                        “Tier 3”
                    ],
                    Value=”Tier 3”,
                    Label=”KYC tier”
                )

                Iss_days = gr.Slider(
                    0,
                    730,
                    Value=365,
                    Step=1,
                    Label=”Validity (days)”,
                    Info=(
                        “Set to 0 to demonstrate an expired credential.”
                    )
                )

            Iss_btn = gr.Button(
                “Sign and issue credential”,
                Variant=”primary”
            )

            Iss_msg = gr.Markdown()

            Iss_json = gr.Code(
                Label=”Verifiable Credential”,
                Language=”json”
            )

        # =====================================================================
        # MODULE 3 – VERIFICATION
        # =====================================================================

        With gr.Tab(
            “3. Verification”
        ):

            Gr.Markdown(
                “Paste a credential to run the trust verification pipeline. “
                “The verifier can recover the issuer public key from the DID.”
            )

            Ver_input = gr.Textbox(
                Label=”Credential JSON”,
                Lines=14,
                Placeholder=(
                    “Paste the Verifiable Credential JSON here...”
                )
            )

            Ver_challenge = gr.Textbox(
                Label=”Holder challenge (optional)”,
                Placeholder=(
                    “Enter the account number provided by the presenter”
                ),
                Info=(
                    “Optional holder-binding test. “
                    “The supplied account number is hashed and compared “
                    “with the sealed credential binding.”
                )
            )

            Ver_btn = gr.Button(
                “Verify credential”,
                Variant=”primary”
            )

            Ver_verdict = gr.Markdown()

            Ver_table = gr.Dataframe(
                Headers=[
                    “Check”,
                    “Result”,
                    “Detail”
                ],
                Interactive=False,
                Wrap=True
            )

        # =====================================================================
        # MODULE 4 – REVOCATION
        # =====================================================================

        With gr.Tab(
            “4. Revocation”
        ):

            Gr.Markdown(
                “When a credential is compromised, the issuing institution “
                “can revoke it. The revocation record is signed and appended “
                “to the hash-chained ledger.”
            )

            With gr.Row():

                Rev_issuer = gr.Dropdown(
                    Issuer_choices(),
                    Label=”Revoking institution”
                )

                Rev_cred = gr.Dropdown(
                    Credential_choices(),
                    Label=”Active credential”
                )

            Rev_reason = gr.Textbox(
                Label=”Reason”,
                Placeholder=(
                    “Device compromised / account closed / fraud reported”
                )
            )

            Rev_btn = gr.Button(
                “Revoke credential”,
                Variant=”stop”
            )

            Rev_msg = gr.Markdown()

            Rev_ledger = gr.Dataframe(
                Headers=[
                    “Block”,
                    “Timestamp”,
                    “Event”,
                    “Hash”,
                    “Previous hash”
                ],
                Value=ledger_rows(),
                Interactive=False,
                Wrap=True
            )

    # =========================================================================
    # EVENT WIRING
    # =========================================================================

    Refresh_btn.click(
        Ui_refresh_home,
        Outputs=[
            Home_stats,
            Ledger_view
        ]
    )

    Reg_btn.click(
        Ui_register,
        Inputs=[
            Reg_name,
            Reg_role
        ],
        Outputs=[
            Reg_out,
            Iss_issuer,
            Iss_holder,
            Rev_issuer
        ]
    )

    Iss_btn.click(
        Ui_issue,
        Inputs=[
            Iss_issuer,
            Iss_holder,
            Iss_name,
            Iss_account,
            Iss_tier,
            Iss_days
        ],
        Outputs=[
            Iss_msg,
            Iss_json,
            Rev_cred
        ]
    )

    Ver_btn.click(
        Ui_verify,
        Inputs=[
            Ver_input,
            Ver_challenge
        ],
        Outputs=[
            Ver_verdict,
            Ver_table
        ]
    )

    Rev_btn.click(
        Ui_revoke,
        Inputs=[
            Rev_issuer,
            Rev_cred,
            Rev_reason
        ],
        Outputs=[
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
#   - use Render’s assigned PORT
#
# For local testing, PORT defaults to 10000.
# =============================================================================

PORT = int(
    Os.environ.get(
        “PORT”,
        “10000”
    )
)

Demo.launch(
    Server_name=”0.0.0.0”,
    Server_port=PORT,
    Debug=False
)

