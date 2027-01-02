// Copyright 2026 Adobe. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

// Unless required by applicable law or agreed to in writing,
// this software is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR REPRESENTATIONS OF ANY KIND, either express or
// implied. See the LICENSE-MIT and LICENSE-APACHE files for the
// specific language governing permissions and limitations under
// each license.

//! End-to-end integration tests for single-pass `PartialClaim` snapshots,
//! `created_assertions` placement, exact COSE-pad underfill absorption, and
//! fail-closed overfill enforcement across detached `sign_embeddable`, embedded
//! JPEG, and embedded MP4 (`Builder::sign` and `Builder::sign_async`).

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::{
    collections::BTreeMap,
    io::{Cursor, Seek},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use async_trait::async_trait;
use c2pa::{
    assertions::{labels, Action, Actions, BmffHash, DataHash},
    compute_bmff_flat_hash,
    dynamic_assertion::{
        AsyncDynamicAssertion, DynamicAssertion, DynamicAssertionContent, PartialAssertionKind,
        PartialClaim, PartialIngredient,
    },
    AsyncSigner, Builder, BuilderIntent, Context, Error, RawReferenceCollection, Reader,
    Relationship, Result, Signer, SigningAlg, ValidationState,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

mod common;

const JPEG_WITH_MANIFEST: &[u8] = include_bytes!("fixtures/CA.jpg");
const JPEG_PLAIN: &[u8] = include_bytes!("fixtures/earth_apollo17.jpg");
const MP4_NO_MANIFEST: &[u8] = include_bytes!("fixtures/video1_no_manifest.mp4");

const DYNAMIC_LABEL_V1: &str = "org.example.dynamic_attestation.v1";
const DYNAMIC_LABEL_STRIPPED: &str = "org.example.dynamic_attestation";

#[derive(Debug, Default)]
struct ObservedClaim {
    assigned_label: String,
    sibling_raw_bytes: BTreeMap<String, Vec<u8>>,
    sibling_kinds: BTreeMap<String, PartialAssertionKind>,
    actions_json: Option<Value>,
    actions_typed: Option<Actions>,
    ingredients: Vec<PartialIngredient>,
    data_hash: Option<Vec<u8>>,
    bmff_hash: Option<Vec<u8>>,
    bmff_version: Option<usize>,
    saw_dynamic_placeholder: bool,
}

fn observe_partial_claim(claim: &PartialClaim, assigned_label: &str) -> Result<ObservedClaim> {
    let mut observed = ObservedClaim {
        assigned_label: assigned_label.to_owned(),
        ..Default::default()
    };

    for pa in claim.finalized_assertions() {
        let base = labels::base(pa.label());
        if pa.label() == assigned_label {
            observed.saw_dynamic_placeholder = true;
        }
        observed
            .sibling_raw_bytes
            .insert(pa.label().to_owned(), pa.data().to_vec());
        observed
            .sibling_kinds
            .insert(pa.label().to_owned(), pa.kind().clone());
        if base == labels::ACTIONS {
            observed.actions_json = Some(pa.to_json()?);
            observed.actions_typed = Some(pa.to_typed::<Actions>()?);
        }
    }

    observed.ingredients = claim.ingredients()?;
    observed.data_hash = claim.data_hash()?.map(|dh| dh.hash);
    if let Some(bh) = claim.bmff_hash()? {
        observed.bmff_version = Some(bh.bmff_version());
        observed.bmff_hash = bh.hash().cloned();
    }
    Ok(observed)
}

#[derive(Clone)]
struct RecordingDynamicAssertion {
    label: String,
    reserve: usize,
    is_created: bool,
    payload: DynamicPayloadMode,
    observed: Arc<Mutex<Option<ObservedClaim>>>,
}

#[derive(Clone)]
enum DynamicPayloadMode {
    /// Emit a compact JSON object (no padding fields) binding the observed hard-binding digest.
    CompactJson,
    /// Emit a caller-chosen JSON document verbatim.
    FixedJson(String),
    /// Emit JSON of an exact byte length (useful for boundary-crossing and overfill tests).
    ExactJsonLen(usize),
    /// Emit CBOR of an exact byte length (useful for exact-fill / overfill tests).
    ExactCborLen(usize),
}

impl RecordingDynamicAssertion {
    fn build_content(
        &self,
        assigned_label: &str,
        claim: &PartialClaim,
    ) -> Result<DynamicAssertionContent> {
        let obs = observe_partial_claim(claim, assigned_label)?;
        let binding_hex = obs
            .data_hash
            .as_deref()
            .or(obs.bmff_hash.as_deref())
            .map(hex::encode)
            .unwrap_or_default();
        let sibling_count = obs.sibling_raw_bytes.len();
        *self.observed.lock().unwrap() = Some(obs);

        match &self.payload {
            DynamicPayloadMode::CompactJson => {
                let body = json!({
                    "schema_version": 1,
                    "binding_sha256": binding_hex,
                    "sibling_count": sibling_count,
                })
                .to_string();
                Ok(DynamicAssertionContent::Json(body))
            }
            DynamicPayloadMode::FixedJson(body) => Ok(DynamicAssertionContent::Json(body.clone())),
            DynamicPayloadMode::ExactJsonLen(target) => {
                let target = *target;
                // Valid JSON string payload with exact byte length (no extra schema fields).
                let prefix = r#"{"v":""#;
                let suffix = r#""}"#;
                assert!(
                    target >= prefix.len() + suffix.len(),
                    "target JSON len {target} too small"
                );
                let fill = target - prefix.len() - suffix.len();
                let mut body = String::with_capacity(target);
                body.push_str(prefix);
                for _ in 0..fill {
                    body.push('a');
                }
                body.push_str(suffix);
                assert_eq!(body.len(), target);
                Ok(DynamicAssertionContent::Json(body))
            }
            DynamicPayloadMode::ExactCborLen(target) => {
                let target = *target;
                // Valid CBOR byte string of exact target length (for sizes not on single-bstr gaps).
                let mut payload = if target <= 24 {
                    c2pa_cbor::to_vec(&c2pa_cbor::Value::Bytes(vec![0x42u8; target - 1]))?
                } else if target <= 257 {
                    c2pa_cbor::to_vec(&c2pa_cbor::Value::Bytes(vec![0x42u8; target - 2]))?
                } else if target <= 65_538 {
                    c2pa_cbor::to_vec(&c2pa_cbor::Value::Bytes(vec![0x42u8; target - 3]))?
                } else {
                    c2pa_cbor::to_vec(&c2pa_cbor::Value::Bytes(vec![0x42u8; target - 5]))?
                };
                if payload.len() != target {
                    // Fallback to 2-element array for single-bstr boundary gaps.
                    let first = if target == 25 {
                        22
                    } else if target == 258 {
                        254
                    } else if target == 65_539 {
                        65_534
                    } else {
                        65_535
                    };
                    payload = c2pa_cbor::to_vec(&c2pa_cbor::Value::Array(vec![
                        c2pa_cbor::Value::Bytes(vec![0x42u8; first]),
                        c2pa_cbor::Value::Bytes(Vec::new()),
                    ]))?;
                }
                assert_eq!(payload.len(), target);
                Ok(DynamicAssertionContent::Cbor(payload))
            }
        }
    }
}

impl DynamicAssertion for RecordingDynamicAssertion {
    fn label(&self) -> String {
        self.label.clone()
    }

    fn reserve_size(&self) -> Result<usize> {
        Ok(self.reserve)
    }

    fn is_created(&self) -> bool {
        self.is_created
    }

    fn content(
        &self,
        label: &str,
        _size: Option<usize>,
        claim: &PartialClaim,
    ) -> Result<DynamicAssertionContent> {
        self.build_content(label, claim)
    }
}

#[async_trait]
impl AsyncDynamicAssertion for RecordingDynamicAssertion {
    fn label(&self) -> String {
        self.label.clone()
    }

    fn reserve_size(&self) -> Result<usize> {
        Ok(self.reserve)
    }

    fn is_created(&self) -> bool {
        self.is_created
    }

    async fn content(
        &self,
        label: &str,
        _size: Option<usize>,
        claim: &PartialClaim,
    ) -> Result<DynamicAssertionContent> {
        tokio::task::yield_now().await;
        self.build_content(label, claim)
    }
}

struct DynamicTestSigner {
    inner: c2pa::CallbackSigner,
    assertions: Mutex<Option<Vec<RecordingDynamicAssertion>>>,
    consume_once: bool,
    dynamic_calls: Arc<AtomicUsize>,
    direct_cose: bool,
    reserve_override: Option<usize>,
}

impl DynamicTestSigner {
    fn new(assertions: Vec<RecordingDynamicAssertion>) -> Self {
        Self {
            inner: common::test_signer(),
            assertions: Mutex::new(Some(assertions)),
            consume_once: false,
            dynamic_calls: Arc::new(AtomicUsize::new(0)),
            direct_cose: false,
            reserve_override: None,
        }
    }

    fn with_direct_cose(mut self, reserve: usize) -> Self {
        self.direct_cose = true;
        self.reserve_override = Some(reserve);
        self
    }

    #[cfg(feature = "file_io")]
    fn with_consume_once(mut self, calls: Arc<AtomicUsize>) -> Self {
        self.consume_once = true;
        self.dynamic_calls = calls;
        self
    }

    fn take_or_clone_assertions(&self) -> Vec<RecordingDynamicAssertion> {
        let count = self.dynamic_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let mut guard = self.assertions.lock().unwrap();
        if self.consume_once {
            assert_eq!(
                count, 1,
                "signer.dynamic_assertions() must be called at most once per sign operation"
            );
            guard.take().unwrap_or_default()
        } else {
            guard.clone().unwrap_or_default()
        }
    }
}

impl Signer for DynamicTestSigner {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        if self.direct_cose {
            let ctx = strict_context();
            return c2pa::cose_sign::sign_claim(
                data,
                &self.inner,
                Signer::reserve_size(self),
                &ctx,
            );
        }
        Signer::sign(&self.inner, data)
    }

    fn alg(&self) -> SigningAlg {
        Signer::alg(&self.inner)
    }

    fn certs(&self) -> Result<Vec<Vec<u8>>> {
        Signer::certs(&self.inner)
    }

    fn reserve_size(&self) -> usize {
        self.reserve_override
            .unwrap_or_else(|| Signer::reserve_size(&self.inner))
    }

    fn direct_cose_handling(&self) -> bool {
        self.direct_cose
    }

    fn dynamic_assertions(&self) -> Vec<Box<dyn DynamicAssertion>> {
        self.take_or_clone_assertions()
            .into_iter()
            .map(|a| Box::new(a) as Box<dyn DynamicAssertion>)
            .collect()
    }
}

#[async_trait]
impl AsyncSigner for DynamicTestSigner {
    async fn sign(&self, data: Vec<u8>) -> Result<Vec<u8>> {
        tokio::task::yield_now().await;
        Signer::sign(self, &data)
    }

    fn alg(&self) -> SigningAlg {
        Signer::alg(&self.inner)
    }

    fn certs(&self) -> Result<Vec<Vec<u8>>> {
        Signer::certs(&self.inner)
    }

    fn reserve_size(&self) -> usize {
        Signer::reserve_size(self)
    }

    fn direct_cose_handling(&self) -> bool {
        self.direct_cose
    }

    fn dynamic_assertions(&self) -> Vec<Box<dyn AsyncDynamicAssertion>> {
        self.take_or_clone_assertions()
            .into_iter()
            .map(|a| Box::new(a) as Box<dyn AsyncDynamicAssertion>)
            .collect()
    }
}

fn strict_context() -> Context {
    let settings = common::test_settings()
        .with_value("verify.verify_after_sign", true)
        .unwrap()
        .with_value("verify.verify_after_sign_hash", true)
        .unwrap()
        .with_value("verify.verify_after_reading", true)
        .unwrap()
        .with_value("verify.verify_trust", false)
        .unwrap()
        .with_value("verify.ocsp_fetch", false)
        .unwrap()
        .with_value("verify.remote_manifest_fetch", false)
        .unwrap()
        .with_value("builder.thumbnail.enabled", false)
        .unwrap();
    Context::new().with_settings(settings).unwrap()
}

fn assert_no_trailing_jumbf_bytes(jumbf: &[u8]) {
    assert!(jumbf.len() >= 8, "JUMBF too short");
    let declared_len = u32::from_be_bytes(jumbf[0..4].try_into().unwrap()) as usize;
    assert_eq!(
        declared_len,
        jumbf.len(),
        "outer JUMBF superbox declared length ({declared_len}) must equal total JUMBF length ({}) with zero trailing bytes",
        jumbf.len()
    );
    assert_eq!(&jumbf[4..8], b"jumb");
}

fn assert_no_validation_failures(reader: &Reader) {
    assert_ne!(
        reader.validation_state(),
        ValidationState::Invalid,
        "reader reported Invalid state: {:?}",
        reader.validation_status()
    );
    if let Some(statuses) = reader.validation_status() {
        assert!(
            statuses.is_empty(),
            "expected zero validation failures, got: {statuses:?}"
        );
    }
}

fn assert_reference_bucket(
    reader: &Reader,
    active_label: &str,
    expected_label: &str,
    expected_created: bool,
) {
    let raw = reader.raw_manifest(active_label).unwrap();
    let suffix = format!("c2pa.assertions/{expected_label}");
    let in_created = raw.references.iter().any(|r| {
        r.collection == RawReferenceCollection::Created && r.target_uri.ends_with(&suffix)
    });
    let in_gathered = raw.references.iter().any(|r| {
        r.collection == RawReferenceCollection::Gathered && r.target_uri.ends_with(&suffix)
    });
    if expected_created {
        assert!(
            in_created,
            "expected {expected_label} in created_assertions, refs: {:?}",
            raw.references
        );
        assert!(
            !in_gathered,
            "did not expect {expected_label} in gathered_assertions, refs: {:?}",
            raw.references
        );
    } else {
        assert!(
            in_gathered,
            "expected {expected_label} in gathered_assertions, refs: {:?}",
            raw.references
        );
        assert!(
            !in_created,
            "did not expect {expected_label} in created_assertions, refs: {:?}",
            raw.references
        );
    }
}

fn assert_siblings_match_reader(
    observed: &ObservedClaim,
    reader: &Reader,
    active_label: &str,
    dynamic_stripped_label: &str,
) {
    assert!(
        !observed.saw_dynamic_placeholder,
        "unfinalized dynamic assertion placeholder leaked into PartialClaim::finalized_assertions()"
    );
    let raw = reader.raw_manifest(active_label).unwrap();
    let mut expected_siblings = BTreeMap::new();
    for assertion in raw.assertions {
        if assertion.label == dynamic_stripped_label {
            continue;
        }
        expected_siblings.insert(assertion.label, assertion.data.to_vec());
    }
    assert_eq!(
        observed.sibling_raw_bytes, expected_siblings,
        "PartialClaim finalized sibling bytes must match Reader::raw_manifest byte-for-byte"
    );
}

#[test]
fn detached_sign_embeddable_exposes_finalized_siblings_ingredient_hash_and_created_placement() {
    // First compute the expected manifest box hash of the parent ingredient `CA.jpg`.
    let ingredient_reader = Reader::from_context(strict_context())
        .with_stream("image/jpeg", Cursor::new(JPEG_WITH_MANIFEST))
        .unwrap();
    let ingredient_active = ingredient_reader.active_label().unwrap().to_owned();
    let expected_ingredient_box_hash = ingredient_reader
        .manifest_box_hash(&ingredient_active)
        .unwrap();

    // Test both `is_created() == true` (must land in created_assertions) and
    // `is_created() == false` (must preserve existing gathered_assertions default).
    for is_created in [true, false] {
        let observed = Arc::new(Mutex::new(None));
        let da = RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: 4096,
            is_created,
            payload: DynamicPayloadMode::CompactJson,
            observed: Arc::clone(&observed),
        };
        let signer = DynamicTestSigner::new(vec![da]);
        let context = strict_context().with_signer(signer);

        let mut builder = Builder::from_context(context)
            .with_definition(json!({
                "title": "Detached Single-Pass Test",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        builder.set_intent(BuilderIntent::Edit);

        // Add signed ingredient with manifest so `c2pa.ingredient.v3` carries `activeManifest.hash`.
        builder
            .add_ingredient_from_stream(
                json!({
                    "title": "parent.jpg",
                    "relationship": "parentOf",
                    "label": "parent_ing"
                })
                .to_string(),
                "image/jpeg",
                &mut Cursor::new(JPEG_WITH_MANIFEST),
            )
            .unwrap();

        // Add actions referencing the ingredient via `ingredientIds` (rewritten by `to_claim()`
        // into salted `ingredients` HashedUris) plus multi-key custom parameters.
        let mut edit_action = Action::new("c2pa.edited");
        edit_action = edit_action
            .set_parameter("ingredientIds", vec!["parent_ing"])
            .unwrap()
            .set_parameter("zebra", "z")
            .unwrap()
            .set_parameter("alpha", "a")
            .unwrap();
        let actions = Actions::new().add_action(edit_action);
        builder.add_assertion(Actions::LABEL, &actions).unwrap();

        // Add a custom JSON sibling assertion.
        builder
            .add_assertion_json(
                "org.example.custom_meta",
                &json!({"note": "detached-sibling", "seq": 7}),
            )
            .unwrap();

        // Attach a finalized detached DataHash for `JPEG_PLAIN`.
        let expected_media_hash = Sha256::digest(JPEG_PLAIN).to_vec();
        let mut dh = DataHash::new("jumbf manifest", "sha256");
        dh.set_hash(expected_media_hash.clone());
        builder.add_assertion(DataHash::LABEL, &dh).unwrap();

        let jumbf = builder.sign_embeddable("application/c2pa").unwrap();
        assert_no_trailing_jumbf_bytes(&jumbf);

        let reader = Reader::from_context(strict_context())
            .with_manifest_data_and_stream(&jumbf, "image/jpeg", Cursor::new(JPEG_PLAIN))
            .unwrap();
        assert_no_validation_failures(&reader);
        let active_label = reader.active_label().unwrap().to_owned();

        assert_reference_bucket(&reader, &active_label, DYNAMIC_LABEL_STRIPPED, is_created);

        let obs = observed
            .lock()
            .unwrap()
            .take()
            .expect("dynamic assertion should have run");
        assert_siblings_match_reader(&obs, &reader, &active_label, DYNAMIC_LABEL_STRIPPED);

        // Hard-binding DataHash observed in PartialClaim matches exact media digest.
        assert_eq!(
            obs.data_hash.as_deref(),
            Some(expected_media_hash.as_slice())
        );

        // Actions assertion observed in PartialClaim reflects post-`to_claim()` rewrite
        // (`ingredientIds` replaced with salted `ingredients` HashedUri).
        let actions_json = obs.actions_json.as_ref().expect("c2pa.actions* JSON");
        assert!(actions_json["actions"].is_array());
        let typed_actions = obs.actions_typed.as_ref().expect("typed Actions");
        let edited = typed_actions
            .actions()
            .iter()
            .find(|a| a.action() == "c2pa.edited")
            .expect("c2pa.edited action");
        let params = edited.parameters().expect("action parameters");
        assert!(
            params.ingredients.as_ref().is_some_and(|v| !v.is_empty()),
            "expected post-to_claim() rewritten ingredients HashedUris"
        );
        assert!(!params.common.contains_key("ingredientIds"));

        // Ingredient snapshot exposes canonical `c2pa_manifest.hash` matching `manifest_box_hash`.
        assert_eq!(obs.ingredients.len(), 1);
        let ing = &obs.ingredients[0];
        assert_eq!(ing.relationship(), &Relationship::ParentOf);
        let ing_manifest = ing
            .c2pa_manifest()
            .expect("ingredient should carry c2pa_manifest/activeManifest");
        assert_eq!(ing_manifest.hash(), expected_ingredient_box_hash);

        // Verify the dynamic assertion JSON written into JUMBF has zero padding fields.
        let raw = reader.raw_manifest(&active_label).unwrap();
        let dyn_raw = raw
            .assertions
            .iter()
            .find(|a| a.label == DYNAMIC_LABEL_STRIPPED)
            .expect("dynamic assertion present");
        let dyn_json: Value = serde_json::from_slice(dyn_raw.data).unwrap();
        assert_eq!(
            dyn_json["binding_sha256"],
            hex::encode(&expected_media_hash)
        );
        assert!(dyn_json.get("pad").is_none());
        assert!(dyn_json.get("pad1").is_none());
        assert!(dyn_json.get("pad2").is_none());
    }
}

#[tokio::test]
async fn embedded_jpeg_sync_and_async_absorb_underfill_across_cbor_boundaries() {
    // Cover exact CBOR integer-width boundaries (23->24, 255->256, 65535->65536)
    // as well as large dynamic underfill (~10 KiB reserved, compact JSON written).
    let cases: &[(&str, usize, DynamicPayloadMode)] = &[
        (
            "boundary_23_24_underfill",
            40,
            DynamicPayloadMode::ExactJsonLen(18),
        ),
        (
            "boundary_24_exact",
            24,
            DynamicPayloadMode::ExactJsonLen(24),
        ),
        (
            "boundary_25_exact",
            25,
            DynamicPayloadMode::ExactJsonLen(25),
        ),
        (
            "boundary_255_256_underfill",
            300,
            DynamicPayloadMode::ExactJsonLen(220),
        ),
        (
            "boundary_256_underfill",
            256,
            DynamicPayloadMode::ExactJsonLen(200),
        ),
        (
            "boundary_258_exact",
            258,
            DynamicPayloadMode::ExactJsonLen(258),
        ),
        ("large_underfill", 10_240, DynamicPayloadMode::CompactJson),
        (
            "boundary_65535_65536_underfill",
            65_600,
            DynamicPayloadMode::ExactJsonLen(65_500),
        ),
        (
            "boundary_65539_underfill",
            65_539,
            DynamicPayloadMode::ExactJsonLen(65_400),
        ),
    ];

    for (name, reserve, payload_mode) in cases {
        // Measure baseline exact-fill JUMBF length for the same `reserve` so we can
        // assert `underfilled_jumbf.len() == exact_fill_placeholder_jumbf.len()`.
        let baseline_obs = Arc::new(Mutex::new(None));
        let baseline_signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: *reserve,
            is_created: true,
            payload: DynamicPayloadMode::ExactCborLen(*reserve),
            observed: baseline_obs,
        }]);
        let mut baseline_builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "JPEG Boundary Test",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        baseline_builder
            .add_assertion_json("org.example.tag", &json!({"case": name}))
            .unwrap();
        let mut baseline_dest = Cursor::new(Vec::new());
        let expected_placeholder_len = baseline_builder
            .sign(
                &baseline_signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut baseline_dest,
            )
            .unwrap()
            .len();

        // Sync `Builder::sign`
        {
            let observed = Arc::new(Mutex::new(None));
            let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
                label: DYNAMIC_LABEL_V1.to_owned(),
                reserve: *reserve,
                is_created: true,
                payload: payload_mode.clone(),
                observed: Arc::clone(&observed),
            }]);
            let mut builder = Builder::from_context(strict_context())
                .with_definition(json!({
                    "title": "JPEG Boundary Test",
                    "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
                }))
                .unwrap();
            builder
                .add_assertion_json("org.example.tag", &json!({"case": name}))
                .unwrap();
            let mut dest = Cursor::new(Vec::new());
            let jumbf = builder
                .sign(
                    &signer,
                    "image/jpeg",
                    &mut Cursor::new(JPEG_PLAIN),
                    &mut dest,
                )
                .unwrap_or_else(|e| panic!("sync JPEG case {name} failed: {e}"));

            assert_eq!(
                jumbf.len(),
                expected_placeholder_len,
                "sync JPEG case {name}: final JUMBF len must equal placeholder len"
            );
            assert_no_trailing_jumbf_bytes(&jumbf);

            dest.rewind().unwrap();
            let reader = Reader::from_context(strict_context())
                .with_stream("image/jpeg", &mut dest)
                .unwrap();
            assert_no_validation_failures(&reader);
            let active = reader.active_label().unwrap().to_owned();
            assert_reference_bucket(&reader, &active, DYNAMIC_LABEL_STRIPPED, true);

            let obs = observed.lock().unwrap().take().unwrap();
            assert_siblings_match_reader(&obs, &reader, &active, DYNAMIC_LABEL_STRIPPED);
            let raw = reader.raw_manifest(&active).unwrap();
            let raw_dh = raw
                .assertions
                .iter()
                .find(|a| a.label == DataHash::LABEL)
                .unwrap();
            let verified_dh: DataHash = c2pa_cbor::from_slice(raw_dh.data).unwrap();
            assert_eq!(obs.data_hash.as_deref(), Some(verified_dh.hash.as_slice()));
        }

        // Async `Builder::sign_async`
        {
            let observed = Arc::new(Mutex::new(None));
            let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
                label: DYNAMIC_LABEL_V1.to_owned(),
                reserve: *reserve,
                is_created: true,
                payload: payload_mode.clone(),
                observed: Arc::clone(&observed),
            }]);
            let mut builder = Builder::from_context(strict_context())
                .with_definition(json!({
                    "title": "JPEG Boundary Test",
                    "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
                }))
                .unwrap();
            builder
                .add_assertion_json("org.example.tag", &json!({"case": name}))
                .unwrap();
            let mut dest = Cursor::new(Vec::new());
            let jumbf = builder
                .sign_async(
                    &signer,
                    "image/jpeg",
                    &mut Cursor::new(JPEG_PLAIN),
                    &mut dest,
                )
                .await
                .unwrap_or_else(|e| panic!("async JPEG case {name} failed: {e}"));

            assert_eq!(
                jumbf.len(),
                expected_placeholder_len,
                "async JPEG case {name}: final JUMBF len must equal placeholder len"
            );
            assert_no_trailing_jumbf_bytes(&jumbf);

            dest.rewind().unwrap();
            let reader = Reader::from_context(strict_context())
                .with_stream("image/jpeg", &mut dest)
                .unwrap();
            assert_no_validation_failures(&reader);
            let active = reader.active_label().unwrap().to_owned();
            assert_reference_bucket(&reader, &active, DYNAMIC_LABEL_STRIPPED, true);

            let obs = observed.lock().unwrap().take().unwrap();
            assert_siblings_match_reader(&obs, &reader, &active, DYNAMIC_LABEL_STRIPPED);
        }
    }
}

#[tokio::test]
async fn embedded_mp4_sync_and_async_expose_post_layout_bmff_hash_and_absorb_underfill() {
    let presign_whole_sha256 = Sha256::digest(MP4_NO_MANIFEST).to_vec();
    let presign_bmff_flat =
        compute_bmff_flat_hash(&mut Cursor::new(MP4_NO_MANIFEST), "sha256").unwrap();

    // Sync `Builder::sign`
    {
        let observed = Arc::new(Mutex::new(None));
        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: 8_192,
            is_created: true,
            payload: DynamicPayloadMode::CompactJson,
            observed: Arc::clone(&observed),
        }]);
        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "MP4 Single-Pass Sync Test",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        builder
            .add_assertion_json("org.example.video_meta", &json!({"mode": "sync"}))
            .unwrap();
        let mut dest = Cursor::new(Vec::new());
        let jumbf = builder
            .sign(
                &signer,
                "video/mp4",
                &mut Cursor::new(MP4_NO_MANIFEST),
                &mut dest,
            )
            .unwrap();
        assert_no_trailing_jumbf_bytes(&jumbf);

        dest.rewind().unwrap();
        let reader = Reader::from_context(strict_context())
            .with_stream("video/mp4", &mut dest)
            .unwrap();
        assert_no_validation_failures(&reader);
        let active = reader.active_label().unwrap().to_owned();
        assert_reference_bucket(&reader, &active, DYNAMIC_LABEL_STRIPPED, true);

        let obs = observed.lock().unwrap().take().unwrap();
        assert_siblings_match_reader(&obs, &reader, &active, DYNAMIC_LABEL_STRIPPED);

        assert_eq!(
            obs.bmff_version,
            Some(3),
            "PartialClaim::bmff_hash() must preserve bmff_version == 3 for c2pa.hash.bmff.v3"
        );
        let observed_bmff_hash = obs
            .bmff_hash
            .as_deref()
            .expect("PartialClaim must expose finalized BmffHash.hash");

        // Extract Reader's verified `c2pa.hash.bmff.v3` hash.
        let raw = reader.raw_manifest(&active).unwrap();
        let raw_bmff = raw
            .assertions
            .iter()
            .find(|a| labels::base(&a.label) == labels::BMFF_HASH)
            .expect("c2pa.hash.bmff.v3 present");
        let verified_bmff: BmffHash = c2pa_cbor::from_slice(raw_bmff.data).unwrap();
        let verified_hash = verified_bmff.hash().expect("BmffHash.hash present");

        assert_eq!(
            observed_bmff_hash, verified_hash,
            "PartialClaim BmffHash.hash must match Reader's verified post-layout c2pa.hash.bmff.v3.hash"
        );
        assert_ne!(
            observed_bmff_hash,
            presign_whole_sha256.as_slice(),
            "post-layout BmffHash.hash must differ from pre-sign whole-file MP4 SHA-256"
        );
        assert_ne!(
            observed_bmff_hash,
            presign_bmff_flat.as_slice(),
            "post-layout BmffHash.hash must reflect stco/co64 rewrite after C2PA uuid insertion"
        );
    }

    // Async `Builder::sign_async`
    {
        let observed = Arc::new(Mutex::new(None));
        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: 8_192,
            is_created: true,
            payload: DynamicPayloadMode::CompactJson,
            observed: Arc::clone(&observed),
        }]);
        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "MP4 Single-Pass Async Test",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        builder
            .add_assertion_json("org.example.video_meta", &json!({"mode": "async"}))
            .unwrap();
        let mut dest = Cursor::new(Vec::new());
        let jumbf = builder
            .sign_async(
                &signer,
                "video/mp4",
                &mut Cursor::new(MP4_NO_MANIFEST),
                &mut dest,
            )
            .await
            .unwrap();
        assert_no_trailing_jumbf_bytes(&jumbf);

        dest.rewind().unwrap();
        let reader = Reader::from_context(strict_context())
            .with_stream("video/mp4", &mut dest)
            .unwrap();
        assert_no_validation_failures(&reader);
        let active = reader.active_label().unwrap().to_owned();
        assert_reference_bucket(&reader, &active, DYNAMIC_LABEL_STRIPPED, true);

        let obs = observed.lock().unwrap().take().unwrap();
        assert_siblings_match_reader(&obs, &reader, &active, DYNAMIC_LABEL_STRIPPED);

        assert_eq!(
            obs.bmff_version,
            Some(3),
            "async PartialClaim::bmff_hash() must preserve bmff_version == 3"
        );
        let observed_bmff_hash = obs
            .bmff_hash
            .as_deref()
            .expect("PartialClaim must expose finalized BmffHash.hash");
        let raw = reader.raw_manifest(&active).unwrap();
        let raw_bmff = raw
            .assertions
            .iter()
            .find(|a| labels::base(&a.label) == labels::BMFF_HASH)
            .expect("c2pa.hash.bmff.v3 present");
        let verified_bmff: BmffHash = c2pa_cbor::from_slice(raw_bmff.data).unwrap();
        let verified_hash = verified_bmff.hash().expect("BmffHash.hash present");

        assert_eq!(observed_bmff_hash, verified_hash);
        assert_ne!(observed_bmff_hash, presign_whole_sha256.as_slice());
        assert_ne!(observed_bmff_hash, presign_bmff_flat.as_slice());
    }
}

#[tokio::test]
async fn oversized_dynamic_assertion_fails_closed_on_jpeg_and_mp4() {
    for (format, media) in [("image/jpeg", JPEG_PLAIN), ("video/mp4", MP4_NO_MANIFEST)] {
        for overfill in [1usize, 128] {
            let reserve = 256;
            let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
                label: DYNAMIC_LABEL_V1.to_owned(),
                reserve,
                is_created: true,
                payload: DynamicPayloadMode::ExactJsonLen(reserve + overfill),
                observed: Arc::new(Mutex::new(None)),
            }]);

            // Sync path must fail closed with BadParam.
            let mut builder = Builder::from_context(strict_context())
                .with_definition(json!({
                    "title": "Oversized Sync Test",
                    "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
                }))
                .unwrap();
            let mut dest = Cursor::new(Vec::new());
            let err = builder
                .sign(&signer, format, &mut Cursor::new(media), &mut dest)
                .expect_err("oversized sync dynamic assertion must fail closed");
            assert!(
                matches!(err, Error::BadParam(_)),
                "expected Error::BadParam for {format} (+{overfill} B), got: {err:?}"
            );

            // Async path must also fail closed with BadParam.
            let mut builder = Builder::from_context(strict_context())
                .with_definition(json!({
                    "title": "Oversized Async Test",
                    "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
                }))
                .unwrap();
            let mut dest = Cursor::new(Vec::new());
            let err = builder
                .sign_async(&signer, format, &mut Cursor::new(media), &mut dest)
                .await
                .expect_err("oversized async dynamic assertion must fail closed");
            assert!(
                matches!(err, Error::BadParam(_)),
                "expected Error::BadParam for async {format} (+{overfill} B), got: {err:?}"
            );
        }
    }

    // Zero reserve_size fails closed without underflow.
    let zero_signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
        label: DYNAMIC_LABEL_V1.to_owned(),
        reserve: 0,
        is_created: true,
        payload: DynamicPayloadMode::CompactJson,
        observed: Arc::new(Mutex::new(None)),
    }]);
    let mut builder = Builder::from_context(strict_context())
        .with_definition(json!({
            "title": "Zero Reserve Test",
            "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
        }))
        .unwrap();
    let err = builder
        .sign(
            &zero_signer,
            "image/jpeg",
            &mut Cursor::new(JPEG_PLAIN),
            &mut Cursor::new(Vec::new()),
        )
        .expect_err("zero reserve_size must fail closed");
    assert!(matches!(err, Error::BadParam(_)), "got {err:?}");
}

#[test]
fn direct_cose_handling_preserves_exact_fill_and_fails_closed_on_size_mismatch() {
    let base_reserve = Signer::reserve_size(&common::test_signer());

    // Exact-fill dynamic assertion under direct_cose_handling succeeds cleanly.
    {
        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: 256,
            is_created: true,
            payload: DynamicPayloadMode::ExactJsonLen(256),
            observed: Arc::new(Mutex::new(None)),
        }])
        .with_direct_cose(base_reserve);

        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Direct COSE Exact Fill",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        let mut dest = Cursor::new(Vec::new());
        builder
            .sign(
                &signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut dest,
            )
            .unwrap();
        dest.rewind().unwrap();
        let reader = Reader::from_context(strict_context())
            .with_stream("image/jpeg", &mut dest)
            .unwrap();
        assert_no_validation_failures(&reader);
    }

    // Underfilled dynamic assertion under direct_cose_handling fails closed on embedded
    // JPEG because the remote COSE signer cannot absorb the JUMBF delta.
    {
        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: 512,
            is_created: true,
            payload: DynamicPayloadMode::ExactJsonLen(128),
            observed: Arc::new(Mutex::new(None)),
        }])
        .with_direct_cose(base_reserve);

        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Direct COSE Underfill",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        let err = builder
            .sign(
                &signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut Cursor::new(Vec::new()),
            )
            .expect_err("direct_cose_handling embedded underfill must fail closed");
        assert!(matches!(err, Error::BadParam(_)), "got {err:?}");
    }

    // Oversized dynamic assertion under direct_cose_handling fails closed before signing.
    {
        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: 128,
            is_created: true,
            payload: DynamicPayloadMode::ExactJsonLen(256),
            observed: Arc::new(Mutex::new(None)),
        }])
        .with_direct_cose(base_reserve);

        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Direct COSE Overfill",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        let err = builder
            .sign(
                &signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut Cursor::new(Vec::new()),
            )
            .expect_err("direct_cose_handling overfill must fail closed");
        assert!(matches!(err, Error::BadParam(_)), "got {err:?}");
    }
}

#[test]
fn multiple_dynamic_assertions_exclude_all_placeholders_and_respect_created_and_settings() {
    // Two distinct underfilled dynamic assertions in one claim: one `is_created() == true`,
    // one `is_created() == false` (default -> gathered).
    let obs_created = Arc::new(Mutex::new(None));
    let obs_gathered = Arc::new(Mutex::new(None));
    let gathered_label = "org.example.dynamic_gathered";

    let signer = DynamicTestSigner::new(vec![
        RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: 4_096,
            is_created: true,
            payload: DynamicPayloadMode::CompactJson,
            observed: Arc::clone(&obs_created),
        },
        RecordingDynamicAssertion {
            label: gathered_label.to_owned(),
            reserve: 2_048,
            is_created: false,
            payload: DynamicPayloadMode::CompactJson,
            observed: Arc::clone(&obs_gathered),
        },
    ]);

    let mut builder = Builder::from_context(strict_context())
        .with_definition(json!({
            "title": "Multi Dynamic Test",
            "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
        }))
        .unwrap();
    builder
        .add_assertion_json("org.example.static_sibling", &json!({"ok": true}))
        .unwrap();

    let mut dest = Cursor::new(Vec::new());
    let jumbf = builder
        .sign(
            &signer,
            "image/jpeg",
            &mut Cursor::new(JPEG_PLAIN),
            &mut dest,
        )
        .unwrap();
    assert_no_trailing_jumbf_bytes(&jumbf);

    dest.rewind().unwrap();
    let reader = Reader::from_context(strict_context())
        .with_stream("image/jpeg", &mut dest)
        .unwrap();
    assert_no_validation_failures(&reader);
    let active = reader.active_label().unwrap().to_owned();

    assert_reference_bucket(&reader, &active, DYNAMIC_LABEL_STRIPPED, true);
    assert_reference_bucket(&reader, &active, gathered_label, false);

    // Neither dynamic placeholder may leak into either dynamic assertion's PartialClaim snapshot.
    for obs in [
        obs_created.lock().unwrap().take().unwrap(),
        obs_gathered.lock().unwrap().take().unwrap(),
    ] {
        assert!(!obs.saw_dynamic_placeholder);
        assert!(
            !obs.sibling_raw_bytes.contains_key(DYNAMIC_LABEL_STRIPPED),
            "created dynamic placeholder leaked"
        );
        assert!(
            !obs.sibling_raw_bytes.contains_key(gathered_label),
            "gathered dynamic placeholder leaked"
        );
        assert!(obs
            .sibling_raw_bytes
            .contains_key("org.example.static_sibling"));
    }

    // Also verify `builder.created_assertion_labels` promotes `is_created() == false`
    // dynamic assertions (including `.v1`-suffixed labels) into `created_assertions`.
    let settings = common::test_settings()
        .with_value("verify.verify_after_sign", true)
        .unwrap()
        .with_value("verify.verify_after_sign_hash", true)
        .unwrap()
        .with_value("verify.verify_after_reading", true)
        .unwrap()
        .with_value("verify.verify_trust", false)
        .unwrap()
        .with_value("builder.thumbnail.enabled", false)
        .unwrap()
        .with_value("builder.created_assertion_labels", vec![DYNAMIC_LABEL_V1])
        .unwrap();
    let ctx = Context::new().with_settings(settings).unwrap();
    let settings_signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
        label: DYNAMIC_LABEL_V1.to_owned(),
        reserve: 1_024,
        is_created: false,
        payload: DynamicPayloadMode::CompactJson,
        observed: Arc::new(Mutex::new(None)),
    }]);
    let mut builder = Builder::from_context(ctx)
        .with_definition(json!({
            "title": "Settings Created Label Test",
            "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
        }))
        .unwrap();
    let mut dest = Cursor::new(Vec::new());
    builder
        .sign(
            &settings_signer,
            "image/jpeg",
            &mut Cursor::new(JPEG_PLAIN),
            &mut dest,
        )
        .unwrap();
    dest.rewind().unwrap();
    let reader = Reader::from_context(strict_context())
        .with_stream("image/jpeg", &mut dest)
        .unwrap();
    assert_no_validation_failures(&reader);
    let active = reader.active_label().unwrap().to_owned();
    assert_reference_bucket(&reader, &active, DYNAMIC_LABEL_STRIPPED, true);
}

#[test]
fn large_cose_pad_underfill_succeeds_within_16bit_limit_and_fails_closed_beyond_it() {
    // ~50 KiB underfill absorbed cleanly into `c2pa.signature` COSE pad (< 65,535 B pad).
    {
        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: 50_000,
            is_created: true,
            payload: DynamicPayloadMode::CompactJson,
            observed: Arc::new(Mutex::new(None)),
        }]);
        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Large COSE Pad Test",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        let mut dest = Cursor::new(Vec::new());
        let jumbf = builder
            .sign(
                &signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut dest,
            )
            .unwrap();
        assert_no_trailing_jumbf_bytes(&jumbf);
        dest.rewind().unwrap();
        let reader = Reader::from_context(strict_context())
            .with_stream("image/jpeg", &mut dest)
            .unwrap();
        assert_no_validation_failures(&reader);
    }

    // > 65,535 B COSE pad underfill fails closed rather than silently corrupting exclusions.
    {
        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: 70_000,
            is_created: true,
            payload: DynamicPayloadMode::CompactJson,
            observed: Arc::new(Mutex::new(None)),
        }]);
        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Excessive COSE Pad Test",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        let err = builder
            .sign(
                &signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut Cursor::new(Vec::new()),
            )
            .expect_err("underfill exceeding COSE pad_cose_sig 16-bit bound must fail closed");
        assert!(matches!(err, Error::CoseSigboxTooSmall), "got {err:?}");
    }
}

#[tokio::test]
async fn authoritative_placeholder_uris_handle_collisions_v1_mix_suffixes_and_reject_instance() {
    // (a) Finalized static sibling + dynamic assertion sharing the exact same label (`org.example.shared`):
    //     static sibling stays visible in `PartialClaim::finalized_assertions()` and untouched in the
    //     final manifest, while the dynamic assertion receives and replaces `org.example.shared__1`.
    {
        let shared_label = "org.example.shared";
        let static_payload = json!({"origin": "static", "seq": 1});
        let dynamic_payload = json!({"origin": "dynamic", "seq": 2}).to_string();
        let observed = Arc::new(Mutex::new(None));

        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: shared_label.to_owned(),
            reserve: 2_048,
            is_created: true,
            payload: DynamicPayloadMode::FixedJson(dynamic_payload.clone()),
            observed: Arc::clone(&observed),
        }]);
        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Static Dynamic Same Label",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        builder
            .add_assertion_json(shared_label, &static_payload)
            .unwrap();

        let mut dest = Cursor::new(Vec::new());
        let jumbf = builder
            .sign(
                &signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut dest,
            )
            .unwrap();
        assert_no_trailing_jumbf_bytes(&jumbf);

        dest.rewind().unwrap();
        let reader = Reader::from_context(strict_context())
            .with_stream("image/jpeg", &mut dest)
            .unwrap();
        assert_no_validation_failures(&reader);
        let active = reader.active_label().unwrap().to_owned();
        assert_reference_bucket(&reader, &active, "org.example.shared__1", true);

        let obs = observed.lock().unwrap().take().unwrap();
        assert_eq!(obs.assigned_label, "org.example.shared__1");
        assert!(!obs.saw_dynamic_placeholder);
        let observed_static = obs
            .sibling_raw_bytes
            .get(shared_label)
            .expect("finalized static sibling org.example.shared must remain visible");
        let observed_static_json: Value = serde_json::from_slice(observed_static).unwrap();
        assert_eq!(observed_static_json, static_payload);
        assert!(
            !obs.sibling_raw_bytes.contains_key("org.example.shared__1"),
            "unfinalized dynamic placeholder org.example.shared__1 must be excluded"
        );
        assert_siblings_match_reader(&obs, &reader, &active, "org.example.shared__1");

        let raw = reader.raw_manifest(&active).unwrap();
        let raw_static = raw
            .assertions
            .iter()
            .find(|a| a.label == shared_label)
            .expect("static org.example.shared preserved");
        assert_eq!(
            serde_json::from_slice::<Value>(raw_static.data).unwrap(),
            static_payload
        );
        let raw_dynamic = raw
            .assertions
            .iter()
            .find(|a| a.label == "org.example.shared__1")
            .expect("dynamic org.example.shared__1 written");
        assert_eq!(
            std::str::from_utf8(raw_dynamic.data).unwrap(),
            dynamic_payload
        );
    }

    // (b) Two dynamic assertions with `.v1`-equivalent labels (`org.example.mix` + `org.example.mix.v1`):
    //     each receives its exact assigned instance (`org.example.mix` vs `org.example.mix__1`),
    //     neither leaks as a placeholder, and neither clobbers the other.
    {
        let obs_first = Arc::new(Mutex::new(None));
        let obs_second = Arc::new(Mutex::new(None));
        let first_body = json!({"slot": "first"}).to_string();
        let second_body = json!({"slot": "second"}).to_string();

        let signer = DynamicTestSigner::new(vec![
            RecordingDynamicAssertion {
                label: "org.example.mix".to_owned(),
                reserve: 1_024,
                is_created: true,
                payload: DynamicPayloadMode::FixedJson(first_body.clone()),
                observed: Arc::clone(&obs_first),
            },
            RecordingDynamicAssertion {
                label: "org.example.mix.v1".to_owned(),
                reserve: 1_024,
                is_created: true,
                payload: DynamicPayloadMode::FixedJson(second_body.clone()),
                observed: Arc::clone(&obs_second),
            },
        ]);
        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Mixed v1 Dynamic Labels",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        let mut dest = Cursor::new(Vec::new());
        let jumbf = builder
            .sign_async(
                &signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut dest,
            )
            .await
            .unwrap();
        assert_no_trailing_jumbf_bytes(&jumbf);

        dest.rewind().unwrap();
        let reader = Reader::from_context(strict_context())
            .with_stream("image/jpeg", &mut dest)
            .unwrap();
        assert_no_validation_failures(&reader);
        let active = reader.active_label().unwrap().to_owned();
        assert_reference_bucket(&reader, &active, "org.example.mix", true);
        assert_reference_bucket(&reader, &active, "org.example.mix__1", true);

        let o1 = obs_first.lock().unwrap().take().unwrap();
        let o2 = obs_second.lock().unwrap().take().unwrap();
        assert_eq!(o1.assigned_label, "org.example.mix");
        assert_eq!(o2.assigned_label, "org.example.mix__1");
        for obs in [&o1, &o2] {
            assert!(!obs.saw_dynamic_placeholder);
            assert!(!obs.sibling_raw_bytes.contains_key("org.example.mix"));
            assert!(!obs.sibling_raw_bytes.contains_key("org.example.mix__1"));
        }

        let raw = reader.raw_manifest(&active).unwrap();
        let a0 = raw
            .assertions
            .iter()
            .find(|a| a.label == "org.example.mix")
            .expect("org.example.mix present");
        let a1 = raw
            .assertions
            .iter()
            .find(|a| a.label == "org.example.mix__1")
            .expect("org.example.mix__1 present");
        assert_eq!(std::str::from_utf8(a0.data).unwrap(), first_body);
        assert_eq!(std::str::from_utf8(a1.data).unwrap(), second_body);
    }

    // (c) Instance-suffixed `DynamicAssertion::label()` (`org.example.inst__1`, `org.example.inst__0`)
    //     fails closed with `Error::BadParam` on both sync and async paths.
    for bad_label in ["org.example.inst__1", "org.example.inst__0"] {
        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: bad_label.to_owned(),
            reserve: 256,
            is_created: true,
            payload: DynamicPayloadMode::CompactJson,
            observed: Arc::new(Mutex::new(None)),
        }]);

        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Instance Suffix Reject Sync",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        let err = builder
            .sign(
                &signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut Cursor::new(Vec::new()),
            )
            .expect_err("instance-suffixed dynamic assertion label must fail closed (sync)");
        assert!(matches!(err, Error::BadParam(_)), "got {err:?}");

        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Instance Suffix Reject Async",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        let err = builder
            .sign_async(
                &signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut Cursor::new(Vec::new()),
            )
            .await
            .expect_err("instance-suffixed dynamic assertion label must fail closed (async)");
        assert!(matches!(err, Error::BadParam(_)), "got {err:?}");
    }

    // (d) Same-suffix `Claim::next_instance` regression: static sibling `xfoo.bar` must NOT bump
    //     dynamic assertion `foo.bar` to `foo.bar__1`.
    {
        let observed = Arc::new(Mutex::new(None));
        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: "foo.bar".to_owned(),
            reserve: 1_024,
            is_created: true,
            payload: DynamicPayloadMode::FixedJson(json!({"target": "foo.bar"}).to_string()),
            observed: Arc::clone(&observed),
        }]);
        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Same Suffix Sibling",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        builder
            .add_assertion_json("xfoo.bar", &json!({"target": "xfoo.bar"}))
            .unwrap();

        let mut dest = Cursor::new(Vec::new());
        builder
            .sign(
                &signer,
                "image/jpeg",
                &mut Cursor::new(JPEG_PLAIN),
                &mut dest,
            )
            .unwrap();

        dest.rewind().unwrap();
        let reader = Reader::from_context(strict_context())
            .with_stream("image/jpeg", &mut dest)
            .unwrap();
        assert_no_validation_failures(&reader);
        let active = reader.active_label().unwrap().to_owned();
        assert_reference_bucket(&reader, &active, "foo.bar", true);

        let obs = observed.lock().unwrap().take().unwrap();
        assert_eq!(obs.assigned_label, "foo.bar");
        assert!(obs.sibling_raw_bytes.contains_key("xfoo.bar"));
        assert!(!obs.sibling_raw_bytes.contains_key("foo.bar"));
        assert_siblings_match_reader(&obs, &reader, &active, "foo.bar");
    }
}

#[tokio::test]
async fn sidecar_no_embed_skips_cose_pad_bloat_and_allows_overfill() {
    let base_reserve = Signer::reserve_size(&common::test_signer());

    for direct_cose in [false, true] {
        // Huge underfill (`reserve = 70_000` > 16-bit COSE pad cap): must succeed and stay compact.
        {
            let observed = Arc::new(Mutex::new(None));
            let da = RecordingDynamicAssertion {
                label: DYNAMIC_LABEL_V1.to_owned(),
                reserve: 70_000,
                is_created: true,
                payload: DynamicPayloadMode::CompactJson,
                observed: Arc::clone(&observed),
            };
            let signer = if direct_cose {
                DynamicTestSigner::new(vec![da]).with_direct_cose(base_reserve)
            } else {
                DynamicTestSigner::new(vec![da])
            };

            let mut builder = Builder::from_context(strict_context())
                .with_definition(json!({
                    "title": "Sidecar Underfill Compact",
                    "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
                }))
                .unwrap();
            builder.set_no_embed(true);
            let mut dest = Cursor::new(Vec::new());
            let jumbf = builder
                .sign(
                    &signer,
                    "image/jpeg",
                    &mut Cursor::new(JPEG_PLAIN),
                    &mut dest,
                )
                .unwrap_or_else(|e| {
                    panic!("sidecar underfill (direct_cose={direct_cose}) failed: {e}")
                });
            assert_no_trailing_jumbf_bytes(&jumbf);
            assert!(
                jumbf.len() < 30_000,
                "sidecar manifest must stay compact without COSE-pad bloat (got {} bytes for 70_000 reserve, direct_cose={direct_cose})",
                jumbf.len()
            );

            dest.rewind().unwrap();
            let reader = Reader::from_context(strict_context())
                .with_manifest_data_and_stream(&jumbf, "image/jpeg", &mut dest)
                .unwrap();
            assert_no_validation_failures(&reader);
            let active = reader.active_label().unwrap().to_owned();
            assert_reference_bucket(&reader, &active, DYNAMIC_LABEL_STRIPPED, true);
            let obs = observed.lock().unwrap().take().unwrap();
            assert_siblings_match_reader(&obs, &reader, &active, DYNAMIC_LABEL_STRIPPED);
        }

        // Overfill (`reserve = 64`, payload = 512 B): must succeed on non-embedded sidecar manifests.
        {
            let da = RecordingDynamicAssertion {
                label: DYNAMIC_LABEL_V1.to_owned(),
                reserve: 64,
                is_created: true,
                payload: DynamicPayloadMode::ExactJsonLen(512),
                observed: Arc::new(Mutex::new(None)),
            };
            let signer = if direct_cose {
                DynamicTestSigner::new(vec![da]).with_direct_cose(base_reserve)
            } else {
                DynamicTestSigner::new(vec![da])
            };

            let mut builder = Builder::from_context(strict_context())
                .with_definition(json!({
                    "title": "Sidecar Overfill Allowed",
                    "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
                }))
                .unwrap();
            builder.set_no_embed(true);
            let mut dest = Cursor::new(Vec::new());
            let jumbf = builder
                .sign_async(
                    &signer,
                    "image/jpeg",
                    &mut Cursor::new(JPEG_PLAIN),
                    &mut dest,
                )
                .await
                .unwrap_or_else(|e| {
                    panic!("sidecar overfill (direct_cose={direct_cose}) failed: {e}")
                });
            assert_no_trailing_jumbf_bytes(&jumbf);

            dest.rewind().unwrap();
            let reader = Reader::from_context(strict_context())
                .with_manifest_data_and_stream(&jumbf, "image/jpeg", &mut dest)
                .unwrap();
            assert_no_validation_failures(&reader);
            let active = reader.active_label().unwrap().to_owned();
            assert_reference_bucket(&reader, &active, DYNAMIC_LABEL_STRIPPED, true);
        }
    }
}

#[cfg(feature = "file_io")]
#[test]
fn fragmented_bmff_single_capture_absorbs_underfill_and_fails_closed_on_overfill() {
    use std::path::PathBuf;

    let mut init_glob = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    init_glob.push("tests/fixtures/bunny/**/BigBuckBunny_2s_init.mp4");
    let pattern = init_glob.as_os_str().to_str().unwrap().to_owned();
    let frag_glob = PathBuf::from("BigBuckBunny_2s*.m4s");
    let base_reserve = Signer::reserve_size(&common::test_signer());

    // (a) Underfilled dynamic assertion with consume-once Signer: succeeds, calls
    //     `dynamic_assertions()` exactly once, preserves `bmff_version == 3`, and verifies cleanly.
    {
        let tempdir = common::tempdirectory().unwrap();
        let output_path = tempdir.path().to_path_buf();
        let observed = Arc::new(Mutex::new(None));
        let dynamic_calls = Arc::new(AtomicUsize::new(0));
        let signer = DynamicTestSigner::new(vec![RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve: 4_096,
            is_created: true,
            payload: DynamicPayloadMode::CompactJson,
            observed: Arc::clone(&observed),
        }])
        .with_consume_once(Arc::clone(&dynamic_calls));

        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": "Fragmented BMFF Underfill",
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        builder.set_intent(BuilderIntent::Create(c2pa::DigitalSourceType::Empty));
        builder
            .sign_fragmented_files(&signer, &init_glob, &frag_glob, &output_path)
            .unwrap();

        assert_eq!(
            dynamic_calls.load(Ordering::SeqCst),
            1,
            "save_to_bmff_fragmented must call signer.dynamic_assertions() exactly once"
        );
        let obs = observed
            .lock()
            .unwrap()
            .take()
            .expect("dynamic assertion should have run for fragmented BMFF");
        assert!(!obs.saw_dynamic_placeholder);
        assert_eq!(
            obs.bmff_version,
            Some(3),
            "fragmented BMFF PartialClaim::bmff_hash() must preserve bmff_version == 3"
        );

        let mut verified_any = false;
        for init in glob::glob(&pattern).unwrap() {
            let p = init.unwrap();
            let init_dir = p.parent().unwrap();
            let frag_pattern = init_dir.join("BigBuckBunny_2s*.m4s");
            let new_output_path = output_path.join(init_dir.file_name().unwrap());
            let output_init = new_output_path.join(p.file_name().unwrap());
            let output_fragments: Vec<PathBuf> = glob::glob(frag_pattern.to_str().unwrap())
                .unwrap()
                .flatten()
                .map(|f| new_output_path.join(f.file_name().unwrap()))
                .collect();

            let reader = Reader::from_context(strict_context())
                .with_fragmented_files(&output_init, &output_fragments)
                .unwrap();
            assert_no_validation_failures(&reader);
            let active = reader.active_label().unwrap().to_owned();
            assert_reference_bucket(&reader, &active, DYNAMIC_LABEL_STRIPPED, true);
            assert_siblings_match_reader(&obs, &reader, &active, DYNAMIC_LABEL_STRIPPED);
            verified_any = true;
        }
        assert!(
            verified_any,
            "expected at least one fragmented BMFF fixture"
        );
    }

    // (b) Overfill fails closed with diagnostic `Error::BadParam` across both COSE modes,
    //     and `direct_cose_handling() == true` underfill also fails closed with `Error::BadParam`.
    let fail_cases = [
        ("overfill_sdk_cose", false, 128usize, 256usize),
        ("overfill_direct_cose", true, 128usize, 256usize),
        ("underfill_direct_cose", true, 512usize, 128usize),
    ];
    for (name, direct_cose, reserve, payload_len) in fail_cases {
        let tempdir = common::tempdirectory().unwrap();
        let output_path = tempdir.path().to_path_buf();
        let dynamic_calls = Arc::new(AtomicUsize::new(0));
        let da = RecordingDynamicAssertion {
            label: DYNAMIC_LABEL_V1.to_owned(),
            reserve,
            is_created: true,
            payload: DynamicPayloadMode::ExactJsonLen(payload_len),
            observed: Arc::new(Mutex::new(None)),
        };
        let signer = if direct_cose {
            DynamicTestSigner::new(vec![da])
                .with_direct_cose(base_reserve)
                .with_consume_once(Arc::clone(&dynamic_calls))
        } else {
            DynamicTestSigner::new(vec![da]).with_consume_once(Arc::clone(&dynamic_calls))
        };

        let mut builder = Builder::from_context(strict_context())
            .with_definition(json!({
                "title": format!("Fragmented BMFF {name}"),
                "claim_generator_info": [{"name": "single_pass_test", "version": "1.0.0"}]
            }))
            .unwrap();
        builder.set_intent(BuilderIntent::Create(c2pa::DigitalSourceType::Empty));
        let err = builder
            .sign_fragmented_files(&signer, &init_glob, &frag_glob, &output_path)
            .expect_err(&format!("fragmented BMFF {name} must fail closed"));
        assert!(
            matches!(err, Error::BadParam(_)),
            "expected Error::BadParam for fragmented BMFF {name}, got: {err:?}"
        );
        assert_eq!(dynamic_calls.load(Ordering::SeqCst), 1);
    }
}
