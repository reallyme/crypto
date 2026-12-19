// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Query native ownership policy without accepting caller policy overrides.

use crypto_core::{CryptoError, RngOutputKind};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoMaterialPolicyQueryRequest, CryptoRandomFillPolicyQueryRequest,
    OperationSecretMaterialPolicy,
};

use super::{
    operation_secret_material_policy, random_fill_secret_material_policy, SecretMaterialOperation,
};

include!("../gen/secret_material/queries.rs");
