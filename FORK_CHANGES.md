# Changes in this fork

This document lists all changes made in this fork compared to upstream
[contentauth/c2pa-rs](https://github.com/contentauth/c2pa-rs), and the reason
for each.

**Upstream base:** tag `c2pa-v0.92.10` (2026-12-22), commit
`a8df737e34b1f0dd7ff7d2ef1304ca873a05e239` on the maintained `stable` release
line (157 commits ahead of `c2pa-v0.91.11` `7bb32d67b984af5cff064ead2a3a538e696ef70d`).
Its binary release is marked pre-release under upstream's pre-1.0
library-release convention. The `0.91` and `0.92` release lines diverged;
the forward merge preserves `c2pa-v0.92.10`'s Claim/Store/crypto module layout,
`ed25519-dalek` 3.0 (`RUSTSEC-2026-0620`), SSRF/OCSP/trust/CAWG/`#2895` `x5chain`
hardening, `#2517` `BmffHash` Merkle helpers, and `#3121` BMFF padding fixes,
with only the project additions described below. Raw signing implementations come
from upstream `c2pa_raw_crypto` 0.3; there is no private certificate-validation
backport.

---

## Reader: explicit store-only verification

**Where:** `sdk/src/reader.rs` (`with_manifest_data` and generated async variant).

**What:** Parse supplied JUMBF with the existing context-aware Store reader,
then call the normal store verifier without subject media. Signatures, assertions
and ingredient checks still run; media hashes remain unchecked. The normal
Reader projection and selected-binding accessor are reused. Callers bound bytes
before parsing, as for the paired API.

**Why:** A store-only inspection must not hash its own JUMBF as if it were media
and then discard the resulting failures. Upstream 0.92.10 exposes this combination
only internally. Remove this wrapper when an equivalent upstream Reader API
preserves the same store verification and unperformed binding distinction.
Embedded input continues to use native `with_stream`; paired stores continue to
use `with_manifest_data_and_stream`. Exclusion-boundary tests preserve their
existing embedded/detached distinction without changing the verifier.

---

## Certificate trust type fix

**Where:** `sdk/src/crypto/cose/certificate_trust/openssl.rs`

**Change:** `verify_param.set_time(st as _)` adapts the epoch to the platform
OpenSSL time type. The old raw-signature module is removed, as upstream requires.

**Why:** Rust type mismatch when building for `i686-linux-android`.

---

## Expose exact salted CBOR assertion hashing

**Where:** `sdk/src/lib.rs` (`cbor_assertion_box_hash`).

**What:** Narrow public wrapper over the existing `UserCbor` conversion and
`Claim::calc_assertion_box_hash`; no new encoder, salt generator or signing path.

**Why:** A remote capture signer must resolve exact public assertion bytes plus
the actual SDK-selected JUMBF salt against a device-composed claim. The public
dynamic-assertion callback supplies that salt while preserving normal SDK
replacement/hash semantics. Upstream 0.92.10 still keeps this hash helper
private; upgrading alone does not provide the required API. Remove the wrapper
when an upstream equivalent is public and preserves the same byte semantics.

---

## Expose Merkle API

**What:** Public `merkle_utils` module with `compute_merkle_root` /
`compute_merkle_proof`; re-exported `MerkleNode`, `C2PAMerkleTree`.

**Why:** Downstream capture/backend code computes C2PA Merkle roots and
inclusion proofs from pre-hashed leaves without reimplementing the algorithm.

---

## Expose BMFF hash utilities

**What:** `compute_bmff_flat_hash` and `compute_bmff_mdat_merkle_roots` in
`sdk/src/assertions/bmff_hash.rs`, re-exported at crate root.

**Why:** Single-read capture signing and backend attestation need the exact
flat hash and Merkle roots the signer will embed. Upstream `#2517` in 0.92.x
exposes `BmffHash::merkle_uuid_boxes`, `MerkleUuidBoxes`, and
`BmffHash::add_merkle_maps_from_accumulator` (preserved untouched), but does not
provide standalone `compute_bmff_flat_hash` or `compute_bmff_mdat_merkle_roots`
convenience helpers.

---

## Expose BMFF video track reader

**Where:** `sdk/src/asset_handlers/bmff_io.rs` (`read_bmff_video_track`,
`BmffVideoTrack`), re-exported at crate root.

**What:** Exposes bounded ISO BMFF video-track structural inspection over the
existing BMFF box/sample-table reader.

**Why:** Source-leaf comparison in `frontend/inreality_ruleset` inspects exact
BMFF video track sample tables without duplicating a parallel MP4 parser.

---

## Builder: pre-injected BMFF Merkle leaves

**What:** `Builder::set_bmff_mdat_hashes` delegates to the selected release's
`BmffHash::add_mdat_leaf_hashes`. The existing upstream Merkle construction and
ordered-mdat/proof validation remain authoritative; those supporting methods
are not a second local implementation.

**Why:** Capture injects Merkle leaves from a single pass over the input
stream before `sign_file`.

---

## Builder: created assertions

**What:** `Builder::add_created_assertion` / `add_created_assertion_json`
delegate to upstream's existing `add_assertion_impl` with `created = true`.

**Why:** Claims V2 signer-attributed assertions for distributed capture paths.

---

## Experimental BMFF v3 variable mdat leaf rows (t2075)

**Where:** `sdk/src/builder.rs`, `sdk/src/assertions/bmff_hash.rs`,
`sdk/tests/bmff_gop_leaves.rs`.

**What:** `Builder::set_bmff_mdat_variable_hashes` delegates to
`BmffHash::add_mdat_variable_leaf_hashes` to serialize complete ordered
SHA-256 leaf rows and positive, checked `variableBlockSizes`. Counts, sizes,
row lengths and physical mdat indices are checked by the real stream verifier;
variable maps without auxiliary proofs require the full leaf row. Per-mdat
range lookup uses physical indices rather than unordered map iteration.
Tree/digest algorithms are unchanged. One/odd/even rows, individual leaf
tampering and malformed serialized maps have focused regression coverage.

**Why:** The isolated Android/common capture experiment needs exact full-payload
GOP byte ranges without pre-sign remuxing. Roots are computed separately, never
serialized as a nonstandard field or substituted for a multi-leaf row.

**Limits:** The pinned Merkle range implementation still starts at box+16,
which differs from C2PA's actual-payload rule for 8-byte mdat headers; the
capture experiment explicitly rejects those headers. This offset must not be
explained by the distinct offset-16 flat-hash exclusion. The existing fixed
injector/root-only verifier remains available unchanged; preserving it is not
independent proof that its root-only/no-auxiliary-proof representation complies
with the C2PA standard. No platform qualification, production activation or
manifest-lane integration is implied by this isolated change.

---

## Store: BMFF flat hash after embed with pre-injected leaves

**Where:** `sdk/src/store/store_io.rs`.

**What:** Always recompute BMFF flat hash post-embed when a BmffHash assertion
is present (removed `needs_hash` gate).

**Why:** Pre-populated Merkle leaves from `set_bmff_mdat_hashes` must get
post-embed binding verification.

---

## Ingredient: public `with_stream`

**Where:** `sdk/src/ingredient.rs`.

**What:** `Ingredient::with_stream` is exposed publicly with explicit `&Context`,
preserving caller-supplied `instance_id` and verifying attached `manifest_data`
against the supplied stream. Operational/resource errors (`InsufficientMemory`,
`OperationCancelled`, `IoError`) are always propagated rather than swallowed by
`builder.ignore_ingredient_errors = true`. Deprecated `Ingredient::from_memory`
was dropped now that all callers pass an explicit `&Context` to `with_stream`.

**Why:** Explicit-context ingredient import preserves caller trust, offline,
thumbnail, and resource-limit settings across capture, editor, provenance, and
server signing paths.

---

## Superseded local changes

- **COSE `x5chain` unprotected label `33` (`#2895`, 0.92.0, with retained cross-bucket guard):**
  Upstream `#2895` rewrote `cert_chain_from_sign1` in `sdk/src/crypto/cose/sign1.rs`
  to locate both integer label `33` and text `"x5chain"` in protected and
  unprotected headers, prefer integer `33` per C2PA 2.5 §13.5, reject same-label
  duplicates across headers (even when malformed), and reject non-bytes array
  entries. Our local `get_unprotected_header_certs` patch is dropped, while we
  retain a cross-bucket guard in `cert_chain_from_sign1` rejecting any `x5chain`
  parameter (integer `33` or text `"x5chain"`) present in both protected and
  unprotected headers so an unsigned `unprotected[33]` can never override a
  signed `protected["x5chain"]` (nor vice versa). `parse_cose_sign1_original`
  also remains local in `sign1.rs`.
- **Builder `sign_embeddable` dynamic assertion finalization (0.92.0):**
  Upstream 0.92.0 removed the duplicate `signer.dynamic_assertions()` call from
  `Builder::sign_embeddable` and delegates directly to `Store::sign_manifest`,
  which captures `dynamic_assertions()` once, reserves placeholders, and writes
  real content in place. Our local `Builder::sign_embeddable` patch and
  `Store::sign_manifest_with_dynamic_assertions` delegate are dropped; our
  consume-once and CAWG regression tests are retained in `sdk/src/builder.rs` to
  prove the invariant continues to hold.
- The ZIP dependency pin and entry-name compatibility workaround were replaced by
  upstream's ZIP 9.x dependency and implementation (9.6.1 in 0.92.10).
- BMFF integer-overflow / underflow hardening and ingredient label collisions
  were already absorbed upstream; 0.92.x adds `#2517` Merkle UUID box helpers
  and `#3121` `free`/`skip` padding exclusion fixes, both preserved untouched.
- The old Claim, Store and raw-signature module files stay deleted. Required
  project behavior is carried into the selected module locations rather than
  restoring obsolete upstream implementations.
- The Android `i686` time-type adaptation remains local at
  `sdk/src/crypto/cose/certificate_trust/openssl.rs`.

---

## Resource length preflight without lazy allocation

**Where:** `sdk/src/resource_store.rs`, `manifest.rs`, `ingredient.rs`,
`reader.rs` (`ResourceStore::resource_len`, `Reader::resource_reference_len`).

**What:** `ResourceStore::resource_len` inspects resident bytes, confined file
metadata, or borrowed lazy assertion/databox slices without copying payloads.
Databox URI lookup reuses the stored hashed reference (rather than inventing an
empty hash that cannot pass existing databox matching). Hash comparison itself is
unchanged. Resolver precedence matches retrieval, including recognized unsupported flattened
manifest references. Inline tests prove length queries do not invoke retrieval.

**Why:** Portable viewers must omit oversized embedded previews before triggering
lazy materialization. Existing stream writes retrieve a Vec before calling the
output writer; a bounded output writer alone cannot enforce that allocation cap.
No store parsing, signature/trust semantics, or original-media limits change.

---

## Current per-claim validation sideband

**Where:** `sdk/src/manifest.rs` and `sdk/src/reader.rs`.

**What:** `Reader::current_validation_status` retains the current read's statuses
before historical ingredient de-duplication and is skipped by serialization.
Reader manifests serialize `validation_status` failures from the
current StatusTracker, attributed by claim URI/label before delta de-duplication.
A present empty list means current signature validation observed no failures;
an absent field means no current signature validation/failure was observed.
This computed sideband is ignored when deserializing Manifest JSON.

**Why:** Historical ingredient reports can contain old issuer trust outcomes,
while aggregate reader errors omit unchanged ancestor outcomes. Preview source
context needs the current containing claim's failures/untrusted state without
reinterpreting old reports or changing SDK verification/trust decisions.

---

## Ingredient: credential-only verification with unverified media binding

**Where:** `sdk/src/ingredient.rs`.

**What:** Additive `with_manifest_data_unverified_binding` uses the normal store
verifier without an asset, never reading media/XMP/container trees. It returns
genuine credential-only signature/trust results separately and retains observed
failures/informational results in the same ingredient. Its signed partial record
omits successes and explicitly describes source-media binding as not performed,
so the SDK aggregate cannot promote an unverified source to valid/trusted. The
existing three-state SDK calls that incomplete record `Invalid`; this is not a
claim of observed media invalidity. Callers must distinguish the explicit unknown
binding from actual recorded failures. Original manifests/resources stay intact;
thumbnail references require a genuinely verified assertion hash. No arbitrary
validation-result setter or source-binding success is introduced. Existing normal
media import remains unchanged, with a shared thumbnail-reference helper.

**Why:** Bounded source validation may be unavailable while credential signatures
still contain actionable negatives. Disabling all verification loses those
records and can turn a previously advisory negative into a new mint-gate refusal.
The credential-only seam retains real evidence without expensive media parsing,
false store-as-media binding failures, or weakening the existing output gate.

---

## Reader: manifest-box conflict identity

**Where:** `sdk/src/reader.rs`.

**What:** Additive `Reader::manifest_box_hash(label)` exposes the existing SDK
manifest-box identity used by ingredient conflict resolution. The method rejects
missing labels/unavailable hashes and adds no validation success or trust claim.

**Why:** A media-backed ingredient may receive a governing store separately from
its embedded store. Callers need to recognize an actual same-label claim conflict
without rejecting equivalent governing claims for different surrounding closure
or store padding, or reimplementing SDK identity semantics.


---

## Imported signed-history preservation and bounded store decoding

**Where:** `sdk/src/claim/claim_core.rs`, `sdk/src/store/store_core.rs`, and
`src/settings/mod.rs`.

**What:** An imported, uncompressed manifest retains its exact JUMBF box bytes
alongside a fingerprint of the SDK's normalized reconstruction. Serialization
and manifest/signature box hashing reuse those original bytes only while the
fingerprint still matches; a changed claim or signature takes the normal SDK
path. Importing a governing ingredient retains earlier inactive manifests in
their original byte order. The optional aggregate decoded-store cap
(`Core::max_decompressed_store_size_in_mb` and scoped synchronous helper
`settings::with_decompressed_store_limit`, implemented via a dedicated
thread-local cell that clamps nested scopes fail-closed (`min`) and combines
fail-closed with `Context` in `Store::from_jumbf_with_context` after 0.92.0
removed thread-local `Settings`)
counts all manifest output, including inactive compressed boxes and trailing
decoded bytes, before materializing claims. The default remains unbounded at the
aggregate level, with the existing per-manifest limit unchanged.

**Why:** LinkedIn preparation must preserve signed prior history and media bytes
without accepting a stale raw cache after mutation. The opt-in aggregate cap
bounds imported credential decoding before an oversized store allocates memory,
including through `jumbf_io::save_jumbf_to_stream` / `BmffIO` where no `&Context`
is threaded by upstream. The maintained 0.92.10 module layout and its separate
manifest/TSA trust policy remain in force. Focused tests live in
`sdk/src/store/linkedin_test.rs` and `sdk/src/settings/mod.rs`.

---

## Remaining upstream issuer-purpose limitation

The integrated Rust-native path in 0.92.10 rejects non-CA delegation, enforces
presented issuer CA/keyCertSign/path-length constraints and checks intermediate
validity. Explicit manifest/TSA trust lists also remain separate, and `#3091`
scopes `allowed_list` to the matching trust kind. However, role-specific issuing
CA EKU enforcement landed on upstream `0.93.0-dev` (`#3040`), not `0.92.x`:
0.92.10 still does not enforce a presented issuing CA's declared EKU purpose, or
the declared purpose of an issuing anchor omitted from the presented chain.
Integration regressions in `packages/inreality-provenance` (`t2254`) retain the
expected rejections for media-only CAs authorizing timestamps and timestamp-only
CAs authorizing capture. Those cases remain open; the 0.92.10 upgrade is not
their closure, and no local PKIX replacement or exceptional certificate patch is
included.

## Additive Builder databox resources

**Where:** `sdk/src/builder.rs` (`Builder::add_databox`).

**What:** Exposes the existing standard `Claim::add_databox` / `put_databox`
path to Builder callers. Payloads use native CBOR byte strings in the C2PA
`c2pa.databoxes` store; the returned SDK `HashedUri` hashes the salted JUMBF
box, independently of a caller's encoded-payload digest. This is the established
databox mechanism, not the newer EmbeddedData assertion representation.
The actual generated claim label is pinned on first use; subsequent label,
claim-version or hash-algorithm changes fail. Boxes are restored before icons
and ingredients allocate further databox IDs. Builder JSON retains the data,
identity and explicit salt. JUMBF working-store archive emission rejects this
capability because Reader::into_builder does not yet restore arbitrary boxes;
no archive roundtrip is claimed.

**Why:** A custom signed descriptor must reference actual native binary boxes
before the normal final signing/hash step. Builder::add_resource only registers
source bytes, and generic add_assertion serializes custom CBOR assertions;
neither provides this mechanism. Upstream main checked 2026-11-16 still lacks
a public arbitrary Builder databox API. Remove this adapter when upstream
provides an equivalent pre-sign API preserving exact salted references.


## Reader: SDK-selected asset binding

**Where:** `sdk/src/reader.rs`, `sdk/src/store/store_core.rs`, `sdk/src/lib.rs`.

**What:** `Reader::selected_asset_binding(label)` exposes the existing SDK
binding resolver and `Claim::hash_assertions` selection, including update
inheritance, created-versus-gathered filtering, exact version/instance labels,
effective algorithm and signed assertion projection. The resolver now retains
its actual claim path; the verifier still consumes the same selected endpoint.
The typed family supplies its positive status vocabulary. The current result
requires a success at the exact selected assertion URI, with scoped failures
winning; informational or historical statuses cannot supply that success.
Missing/conflicting selection is an error. Selection is not authentication or
source availability. Boxes/collections retain per-entry algorithm overrides.

**Why:** Compound assets contain part hashes and supporting multi-asset maps.
Reader's compact assertions omit some standard bindings; prefix-counting detailed
JSON or rewalking updates in consumers cannot reproduce the SDK's selection.
Consumers can now retain their trust/account/continuity policies over SDK facts.
Remove this accessor when an upstream typed Reader API provides the same exact
selection and current-result scope. Focused selector defenses are in Reader's
`selected_asset_binding_preserves_sdk_selection_and_exact_current_scope` test;
Core integration tests exercise ordinary containers, updates and the exact
owned Pixel compound assets.


## Reader: original selected claim and COSE material

**Where:** `sdk/src/reader.rs`, `claim/claim_core.rs`,
`store/store_core.rs` and `crypto/cose/sign1.rs`.

**What:** `Reader::claim_material(label)` exposes the existing parsed Store's
original imported CBOR, original COSE envelope, original uncompressed manifest
box and SDK compression flag, without verification authority. Missing original
bytes/labels refuse; locally reconstructed/JSON fields cannot fabricate them.
The existing original-data/signature retention and Store selector remain the
source. Store parsing additionally rejects repeated manifest labels and multiple
signature payloads before they can silently collapse to one selected identity.
`parse_cose_sign1_original` uses the existing coset decoder without replacing the
attached payload; the normal verification parser retains its tagged detached
verification behavior. Certificate extraction builds on upstream `#2895`'s `cert_chain_from_sign1`
(recognizing integer label 33 and text `"x5chain"`, preferring integer 33 within
a header, and rejecting malformed entries) with a retained cross-bucket guard
that rejects `x5chain` present in both protected and unprotected headers
(including `protected["x5chain"]` + `unprotected[33]`).

**Why:** Backend issuance requires a hash of verbatim claim bytes, while
credential lookup needs untrusted DER candidates. Display JSON and the
verification helper's supplied payload cannot preserve these identities.
The inspected public Reader/COSE surface has no equivalent original-material
accessor. Remove these additive APIs when upstream exposes the same retained
bytes and exact selection/ambiguity contract. Hosts retain complete-envelope,
depth/resource and compressed-format admission policy. No expanded format,
source authorization, trust or certificate-purpose qualification is implied.

---

## Reader: immutable raw manifest reading boundary

**Where:** `sdk/src/reader/raw.rs`, `sdk/src/reader.rs`, `sdk/src/lib.rs`,
`sdk/tests/raw_reader.rs`, `README.md`.

**What:** `Reader::raw_manifest(label)` borrows original claim CBOR, original
signature-box payload, complete raw assertion inventory (including unfamiliar
CBOR/JSON/binary/UUID assertions), and a single SDK-normalized reference
inventory without mutable Store/Claim exposure or validation changes.

**Why:** `inreality-model`'s canonical reader requires lossless original claim
and assertion payload inventory that upstream `Reader`'s compact JSON/Manifest
projections omit or normalize away.

---

## Pure-Rust `flate2` backend for `zip` (deterministic deflate parity)

**Where:** `sdk/Cargo.toml`.

**What:** Switched `zip` from `"deflate-flate2-zlib-rs"` (upstream `#3164`) to
`"deflate-flate2"` with `flate2` pinned explicitly to
`default-features = false, features = ["miniz_oxide"]`, and removed the
now-redundant `"dep:flate2"` from the `pdf` feature.

**Why:** Cargo feature unification caused `zip`'s `"deflate-flate2-zlib-rs"` to
enable `flate2/zlib-rs` workspace-wide, altering deterministic deflate byte
streams in downstream `png`-using workspaces. Pinning `flate2/miniz_oxide`
directly preserves full OPC `[Content_Types].xml` deflate decompression without
introducing `zlib-rs` or depending on the `rust_backend` alias.

---

## Direct `serde_json::Value` serializer in `utils::json_b64::to_json_b64`

**Where:** `sdk/src/utils/json_b64.rs`.

**What:** Replaced `to_json_b64`'s intermediate `c2pa_cbor::value::to_value`
round-trip with a direct `serde::Serializer` producing `serde_json::Value`,
encoding `serialize_bytes` as `b64'<base64>'` while preserving full `0..=u64::MAX`
integers. `from_json_b64` continues to reject `u64 > i64::MAX` without
truncation.

**Why:** Upstream `0.92.0` (`#2998`, tracked as `contentauth/c2pa-cbor#39`)
caused `Reader::json()` / `Reader::json_checked()` to fail with
`Encoding error: u64 value ... too large for i64` on manifests containing
spec-valid UTF-8 JSON assertions with unsigned 64-bit integers above `i64::MAX`.
Drop once upstream `contentauth/c2pa-cbor#39` lands.

---

## Deterministic CBOR assertions and single-pass dynamic assertion signing

**Where:** `sdk/src/assertion.rs`, `sdk/src/dynamic_assertion.rs`,
`sdk/src/claim/claim_core.rs`, `sdk/src/store/store_core.rs`,
`sdk/src/store/store_io.rs`, `sdk/tests/single_pass_dynamic_assertions.rs`.

**What:**
- Switched `AssertionCbor::to_cbor_assertion` from `c2pa_cbor::to_vec` to
  `c2pa_cbor::to_vec_deterministic` so map-backed assertion fields (such as
  `ActionParameters::common`) serialize identically across repeated passes.
- Extended `PartialClaim` with finalized active-claim assertion snapshots
  (`PartialAssertion`, `PartialAssertionKind`, `PartialIngredient`,
  `finalized_assertions()`, `find_finalized_assertion()`, `ingredients()`,
  `data_hash()`, and `bmff_hash()` preserving `bmff_version`) while keeping
  `PartialClaim::assertions()` backward-compatible. Snapshots are populated
  after hard-binding finalization across `sign_manifest`, `save_to_stream`
  (sync and async, only when dynamic assertions are present), and
  `save_to_bmff_fragmented`, strictly excluding unfinalized dynamic assertion
  placeholders via the authoritative `placeholder_uris` returned by
  `add_dynamic_assertion_placeholders`.
- Added backward-compatible `is_created() -> bool` (default `false`) to
  `DynamicAssertion` and `AsyncDynamicAssertion`, matched base labels in
  `created_assertion_labels`, rejected instance-suffixed dynamic assertion
  labels (`__N`) fail-closed, matched dynamic assertion replacement 1:1 by
  assigned `(raw_label, instance)` from `placeholder_uris`, and tightened
  `Claim::next_instance` and `Claim::update_assertion` to exact label/URI
  matching instead of substring `.contains()`.
- Replaced dynamic assertion placeholder synthesis with exact-length valid CBOR
  across all CBOR integer-width boundaries (`23->24`, `255->256`,
  `65535->65536`), reused a single `signer.dynamic_assertions()` capture in
  `save_to_bmff_fragmented`, and absorbed dynamic assertion underfill on
  embedded uncompressed streams (`!direct_cose_handling()`) into standard
  `c2pa.signature` COSE padding while failing closed on overfill or
  unreconcilable placeholder size mismatches and keeping non-embedded sidecar
  (`no_embed`) manifests compact.

**Why:** Single-pass dynamic assertions that cryptographically bind finalized
sibling assertion bytes, ingredient manifest hashes, and post-layout hard
bindings (`c2pa.hash.data` / `c2pa.hash.bmff.v3`) need deterministic CBOR
serialization, an exact finalized claim snapshot excluding unfinalized
placeholders, deterministic `created_assertions` placement, and exact
embedded placeholder-length preservation without injecting schema padding into
dynamic assertions or corrupting stream exclusions / BMFF chunk offsets.
