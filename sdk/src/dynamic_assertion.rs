// Copyright 2024 Adobe. All rights reserved.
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

#![deny(missing_docs)]

use std::{collections::HashSet, slice::Iter};

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde_bytes::ByteBuf;

// Publish PostValidator trait from this module.
pub use crate::reader::{AsyncPostValidator, PostValidator};
use crate::{
    assertion::{Assertion, AssertionBase, AssertionData},
    assertions::{labels, BmffHash, DataHash, Ingredient as AssertionIngredient, Relationship},
    claim::{Claim, ClaimAssertion},
    error::Error,
    hashed_uri::HashedUri,
    maybe_send_sync::{MaybeSend, MaybeSync},
    utils::json_b64::cbor_to_json_b64,
    Result,
};

/// The type of content that can be returned by a [`DynamicAssertion`] content call.
pub enum DynamicAssertionContent {
    /// The assertion is a CBOR-encoded binary blob.
    Cbor(Vec<u8>),

    /// The assertion is a JSON-encoded string.
    Json(String),

    /// The assertion is a binary blob with a content type.
    Binary(String, Vec<u8>),
}

/// A `DynamicAssertion` is an assertion that has the ability to adjust
/// its content based on other assertions within the overall [`Manifest`].
///
/// Use `DynamicAssertion` when the overall signing path is synchronous.
///
/// [`Manifest`]: crate::Manifest
pub trait DynamicAssertion {
    /// Return the preferred label for this assertion.
    ///
    /// Note that the label may be adjusted in case multiple assertions
    /// return the same preferred label (i.e. a `_2`, `_3`, etc. suffix
    /// may be added).
    fn label(&self) -> String;

    /// Return the expected size of the final assertion content in bytes.
    ///
    /// This function will be called by the [`Builder`] API if the hard
    /// binding assertion in use requires that the assertion size be locked
    /// down in order to complete file layout (i.e. when using a data hash
    /// assertion).
    ///
    /// [`Builder`]: crate::Builder
    fn reserve_size(&self) -> Result<usize>;

    /// Return `true` if this assertion should be placed in a C2PA v2 claim's
    /// `created_assertions` list rather than `gathered_assertions`.
    ///
    /// Defaults to `false`, preserving existing behavior (which falls back to
    /// [`BuilderSettings::created_assertion_labels`](crate::settings::BuilderSettings::created_assertion_labels)
    /// or `gathered_assertions`).
    fn is_created(&self) -> bool {
        false
    }

    /// Return the final assertion content.
    ///
    /// The `label` parameter will contain the final assigned label for
    /// this assertion.
    ///
    /// If the hard binding assertion requires that the assertion size
    /// be predicted in advance, then `size` will contain the number of bytes
    /// specified by a previous call to `reserve_size`. Returning content larger
    /// than the reserved budget fails signing; on embedded streams with SDK
    /// COSE handling (`direct_cose_handling() == false`), smaller content is
    /// absorbed into standard `c2pa.signature` COSE padding.
    ///
    /// The `claim` structure will contain information about the preliminary
    /// C2PA claim as known at the time of this call.
    fn content(
        &self,
        label: &str,
        size: Option<usize>,
        claim: &PartialClaim,
    ) -> Result<DynamicAssertionContent>;
}

/// An `AsyncDynamicAssertion` is an assertion that has the ability
/// to adjust its content based on other assertions within the
/// overall [`Manifest`].
///
/// Use `AsyncDynamicAssertion` when the overall signing path is asynchronous.
///
/// [`Manifest`]: crate::Manifest
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait AsyncDynamicAssertion: MaybeSync + MaybeSend {
    /// Return the preferred label for this assertion.
    ///
    /// Note that the label may be adjusted in case multiple assertions
    /// return the same preferred label (i.e. a `_2`, `_3`, etc. suffix
    /// may be added).
    fn label(&self) -> String;

    /// Return the expected size of the final assertion content in bytes.
    ///
    /// This function will be called by the [`Builder`] API if the hard
    /// binding assertion in use requires that the assertion size be locked
    /// down in order to complete file layout (i.e. when using a data hash
    /// assertion).
    ///
    /// [`Builder`]: crate::Builder
    fn reserve_size(&self) -> Result<usize>;

    /// Return `true` if this assertion should be placed in a C2PA v2 claim's
    /// `created_assertions` list rather than `gathered_assertions`.
    ///
    /// Defaults to `false`, preserving existing behavior (which falls back to
    /// [`BuilderSettings::created_assertion_labels`](crate::settings::BuilderSettings::created_assertion_labels)
    /// or `gathered_assertions`).
    fn is_created(&self) -> bool {
        false
    }

    /// Return the final assertion content.
    ///
    /// The `label` parameter will contain the final assigned label for
    /// this assertion.
    ///
    /// If the hard binding assertion requires that the assertion size
    /// be predicted in advance, then `size` will contain the number of bytes
    /// specified by a previous call to `reserve_size`. Returning content larger
    /// than the reserved budget fails signing; on embedded streams with SDK
    /// COSE handling (`direct_cose_handling() == false`), smaller content is
    /// absorbed into standard `c2pa.signature` COSE padding.
    ///
    /// The `claim` structure will contain information about the preliminary
    /// C2PA claim as known at the time of this call.
    async fn content(
        &self,
        label: &str,
        size: Option<usize>,
        claim: &PartialClaim,
    ) -> Result<DynamicAssertionContent>;
}

/// Payload encoding kind of a finalized assertion exposed via [`PartialClaim`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PartialAssertionKind {
    /// UTF-8 JSON assertion payload (`application/json`).
    Json,

    /// CBOR assertion payload (`application/cbor`).
    Cbor,

    /// Binary assertion payload with its MIME media type.
    Binary(String),

    /// UUID assertion payload with its hex UUID and content type.
    Uuid {
        /// Hex-encoded UUID identifying the assertion schema.
        uuid: String,

        /// Content type associated with the UUID assertion payload.
        content_type: String,
    },
}

/// Finalized metadata extracted from a `c2pa.ingredient*` assertion in a [`PartialClaim`].
///
/// Normalizes across `c2pa.ingredient` (v1), `c2pa.ingredient.v2`, and
/// `c2pa.ingredient.v3` so callers can read [`Self::c2pa_manifest`] (which
/// covers v1/v2 `c2pa_manifest` and v3 `activeManifest`) uniformly.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PartialIngredient {
    label: String,
    relationship: Relationship,
    instance_id: Option<String>,
    title: Option<String>,
    format: Option<String>,
    c2pa_manifest: Option<HashedUri>,
    claim_signature: Option<HashedUri>,
}

impl PartialIngredient {
    /// Exact JUMBF instance label of the ingredient assertion (e.g. `c2pa.ingredient.v3`
    /// or `c2pa.ingredient.v3__1`).
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Relationship of this ingredient to the active asset.
    pub fn relationship(&self) -> &Relationship {
        &self.relationship
    }

    /// Optional XMP `instanceID` recorded on the ingredient assertion.
    pub fn instance_id(&self) -> Option<&str> {
        self.instance_id.as_deref()
    }

    /// Optional `dc:title` recorded on the ingredient assertion.
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Optional `dc:format` MIME type recorded on the ingredient assertion.
    pub fn format(&self) -> Option<&str> {
        self.format.as_deref()
    }

    /// Hashed URI reference to the ingredient's active manifest box (`activeManifest`
    /// on v3, `c2pa_manifest` on v1/v2), carrying the canonical manifest box digest in
    /// [`HashedUri::hash`].
    pub fn c2pa_manifest(&self) -> Option<&HashedUri> {
        self.c2pa_manifest.as_ref()
    }

    /// Optional hashed URI reference to the ingredient's claim signature box (v3).
    pub fn claim_signature(&self) -> Option<&HashedUri> {
        self.claim_signature.as_ref()
    }
}

/// Snapshot of a finalized assertion present in the active claim when
/// [`DynamicAssertion::content`] or [`AsyncDynamicAssertion::content`] runs.
///
/// Unfinalized dynamic assertion placeholders are excluded from these snapshots.
/// [`Self::data`] returns the exact raw payload bytes written into the assertion's
/// JUMBF content box (byte-for-byte identical to [`crate::RawAssertion::data`]).
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PartialAssertion {
    label: String,
    kind: PartialAssertionKind,
    data: Vec<u8>,
}

impl PartialAssertion {
    pub(crate) fn from_claim_assertion(claim_assertion: &ClaimAssertion) -> Self {
        let assertion = claim_assertion.assertion();
        let kind = match assertion.decode_data() {
            AssertionData::Json(_) => PartialAssertionKind::Json,
            AssertionData::Cbor(_) => PartialAssertionKind::Cbor,
            AssertionData::Binary(_) => {
                PartialAssertionKind::Binary(assertion.content_type().to_owned())
            }
            AssertionData::Uuid(uuid, _) => PartialAssertionKind::Uuid {
                uuid: uuid.clone(),
                content_type: assertion.content_type().to_owned(),
            },
        };
        Self {
            label: claim_assertion.label(),
            kind,
            data: assertion.data().to_vec(),
        }
    }

    /// Exact JUMBF instance label of this assertion (including version and `__N`
    /// instance suffix when present).
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Payload encoding kind of this assertion.
    pub fn kind(&self) -> &PartialAssertionKind {
        &self.kind
    }

    /// Exact raw payload bytes stored in the assertion's JUMBF content box.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Decode this assertion's payload into a JSON value using the SDK's `json_b64`
    /// representation for CBOR byte strings (matching [`crate::ManifestAssertion`]
    /// and internal `Assertion::as_json_object`).
    pub fn to_json(&self) -> Result<serde_json::Value> {
        match &self.kind {
            PartialAssertionKind::Json => Ok(serde_json::from_slice(&self.data)?),
            PartialAssertionKind::Cbor => {
                let value: c2pa_cbor::Value = c2pa_cbor::from_slice(&self.data)?;
                Ok(cbor_to_json_b64(value))
            }
            PartialAssertionKind::Binary(_) => {
                Ok(serde_json::to_value(ByteBuf::from(self.data.clone()))?)
            }
            PartialAssertionKind::Uuid { uuid, .. } => Ok(serde_json::json!({
                "uuid": uuid,
                "data": ByteBuf::from(self.data.clone()),
            })),
        }
    }

    /// Deserialize a CBOR or JSON assertion payload into a typed Rust struct
    /// (for example [`crate::assertions::Actions`], [`DataHash`], or [`BmffHash`]).
    pub fn to_typed<T: DeserializeOwned>(&self) -> Result<T> {
        match &self.kind {
            PartialAssertionKind::Cbor => Ok(c2pa_cbor::from_slice(&self.data)?),
            PartialAssertionKind::Json => Ok(serde_json::from_slice(&self.data)?),
            PartialAssertionKind::Binary(_) | PartialAssertionKind::Uuid { .. } => {
                Err(Error::UnsupportedType)
            }
        }
    }

    /// Decode this assertion as a [`PartialIngredient`] if its label belongs to the
    /// `c2pa.ingredient*` family. Returns `Ok(None)` for non-ingredient assertions.
    pub fn to_ingredient(&self) -> Result<Option<PartialIngredient>> {
        if labels::base(&self.label) != labels::INGREDIENT {
            return Ok(None);
        }
        if !matches!(self.kind, PartialAssertionKind::Cbor) {
            return Err(Error::UnsupportedType);
        }
        let assertion = Assertion::from_data_cbor(&self.label, &self.data);
        let decoded = AssertionIngredient::from_assertion(&assertion)?;
        let c2pa_manifest = decoded.c2pa_manifest();
        let claim_signature = decoded.signature();
        Ok(Some(PartialIngredient {
            label: self.label.clone(),
            relationship: decoded.relationship,
            instance_id: decoded.instance_id,
            title: decoded.title,
            format: decoded.format,
            c2pa_manifest,
            claim_signature,
        }))
    }
}

/// Describes information from the preliminary C2PA Claim that may
/// be helpful in constructing the final content of a [`DynamicAssertion`]
/// or [`AsyncDynamicAssertion`].
#[derive(Debug, Default, Eq, PartialEq)]
pub struct PartialClaim {
    assertion_uris: Vec<HashedUri>,
    assertion_snapshots: Vec<PartialAssertion>,
    pub(crate) manifest_timestamp: Option<crate::crypto::asn1::rfc3161::TstInfo>,
}

impl PartialClaim {
    /// Return an iterator over the assertion hashed URIs in this Claim.
    pub fn assertions(&self) -> Iter<'_, HashedUri> {
        self.assertion_uris.iter()
    }

    /// Return an iterator over snapshots of all finalized assertions in the active
    /// claim, strictly excluding unfinalized dynamic assertion placeholders.
    pub fn finalized_assertions(&self) -> Iter<'_, PartialAssertion> {
        self.assertion_snapshots.iter()
    }

    /// Look up a finalized assertion snapshot by its exact JUMBF instance label
    /// (for example `"c2pa.actions.v2"`, `"c2pa.ingredient.v3__1"`, or
    /// `"c2pa.hash.data"`).
    pub fn find_finalized_assertion(&self, label: &str) -> Option<&PartialAssertion> {
        self.assertion_snapshots
            .iter()
            .find(|assertion| assertion.label() == label)
    }

    /// Return decoded [`PartialIngredient`] snapshots for every finalized
    /// `c2pa.ingredient*` assertion in the active claim, in assertion-store order.
    pub fn ingredients(&self) -> Result<Vec<PartialIngredient>> {
        let mut ingredients = Vec::new();
        for assertion in &self.assertion_snapshots {
            if let Some(ingredient) = assertion.to_ingredient()? {
                ingredients.push(ingredient);
            }
        }
        Ok(ingredients)
    }

    /// Decode the finalized `c2pa.hash.data` hard-binding assertion, if present.
    pub fn data_hash(&self) -> Result<Option<DataHash>> {
        let Some(assertion) = self
            .assertion_snapshots
            .iter()
            .find(|a| labels::base(a.label()) == labels::DATA_HASH)
        else {
            return Ok(None);
        };
        if !matches!(assertion.kind(), PartialAssertionKind::Cbor) {
            return Err(Error::UnsupportedType);
        }
        let raw = Assertion::from_data_cbor(assertion.label(), assertion.data());
        DataHash::from_assertion(&raw).map(Some)
    }

    /// Decode the finalized `c2pa.hash.bmff*` hard-binding assertion, if present.
    pub fn bmff_hash(&self) -> Result<Option<BmffHash>> {
        let Some(assertion) = self
            .assertion_snapshots
            .iter()
            .find(|a| labels::base(a.label()) == labels::BMFF_HASH)
        else {
            return Ok(None);
        };
        if !matches!(assertion.kind(), PartialAssertionKind::Cbor) {
            return Err(Error::UnsupportedType);
        }
        let raw = Assertion::from_data_cbor(assertion.label(), assertion.data());
        BmffHash::from_assertion(&raw).map(Some)
    }

    pub(crate) fn add_assertion(&mut self, assertion: &HashedUri) {
        self.assertion_uris.push(assertion.clone());
    }

    pub(crate) fn from_claim(claim: &Claim, excluded_labels: &HashSet<String>) -> Self {
        let mut partial = Self::default();
        for assertion in claim.assertions() {
            partial.add_assertion(assertion);
        }
        for claim_assertion in claim.claim_assertion_store() {
            let label = claim_assertion.label();
            if !excluded_labels.contains(&label) {
                partial
                    .assertion_snapshots
                    .push(PartialAssertion::from_claim_assertion(claim_assertion));
            }
        }
        partial
    }
}
