// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
import { stackProfiles } from "./generate_curve_keypairs.mjs";
import { parseHpkeConstantsDescriptor } from "./generate_hpke_constants.mjs";
import { format, header } from "./generate_rust_views.mjs";
import { byteReader } from "./generate_sdk_widths.mjs";

// Registration never enables an implementation. Each reviewed Rust backend
// has one Cargo gate, shared by capability reporting and dispatch.
const providers = new Map([
  ["HPKE_KEM_ID_DHKEM_P256_HKDF_SHA256", ["DhKemP256HkdfSha256", "kem-dh-p256", "hpke::kem::DhP256HkdfSha256"]],
  ["HPKE_KEM_ID_DHKEM_P384_HKDF_SHA384", ["DhKemP384HkdfSha384", "kem-dh-p384", "hpke::kem::DhP384HkdfSha384"]],
  ["HPKE_KEM_ID_DHKEM_P521_HKDF_SHA512", ["DhKemP521HkdfSha512", "kem-dh-p521", "hpke::kem::DhP521HkdfSha512"]],
  ["HPKE_KEM_ID_DHKEM_SECP256K1_HKDF_SHA256", ["DhKemSecp256k1HkdfSha256", "kem-secp256k1", "$crate::secp256k1::DhKemSecp256k1HkdfSha256"]],
  ["HPKE_KEM_ID_DHKEM_X25519_HKDF_SHA256", ["DhKemX25519HkdfSha256", "kem-x25519", "hpke::kem::X25519HkdfSha256"]],
  ["HPKE_KEM_ID_DHKEM_X448_HKDF_SHA512", ["DhKemX448HkdfSha512", "kem-x448", "$crate::x448::DhKemX448HkdfSha512"]],
  ["HPKE_KEM_ID_ML_KEM_512", ["MlKem512", "kem-ml-kem-512", "$crate::mlkem512::MlKem512"]],
  ["HPKE_KEM_ID_ML_KEM_768", ["MlKem768", "kem-ml-kem-768", "hpke::kem::MlKem768"]],
  ["HPKE_KEM_ID_ML_KEM_1024", ["MlKem1024", "kem-ml-kem-1024", "hpke::kem::MlKem1024"]],
  ["HPKE_KEM_ID_ML_KEM_768_P256", ["MlKem768P256", "kem-ml-kem-768-p256", "$crate::mlkem768p256::MlKem768P256"]],
  ["HPKE_KEM_ID_ML_KEM_1024_P384", ["MlKem1024P384", "kem-ml-kem-1024-p384", "$crate::mlkem1024p384::MlKem1024P384"]],
  ["HPKE_KEM_ID_X_WING", ["XWing", "kem-x-wing", "hpke::kem::XWing"]],
  ["HPKE_KDF_ID_HKDF_SHA256", ["HkdfSha256", "kdf-hkdf-sha256", "hpke::kdf::HkdfSha256"]],
  ["HPKE_KDF_ID_HKDF_SHA384", ["HkdfSha384", "kdf-hkdf-sha384", "hpke::kdf::HkdfSha384"]],
  ["HPKE_KDF_ID_HKDF_SHA512", ["HkdfSha512", "kdf-hkdf-sha512", "hpke::kdf::HkdfSha512"]],
  ["HPKE_KDF_ID_SHAKE256", ["Shake256", "kdf-shake256", "hpke::kdf::KdfShake256"]],
  ["HPKE_AEAD_ID_AES_128_GCM", ["Aes128Gcm", "aead-aes128-gcm", "hpke::aead::AesGcm128"]],
  ["HPKE_AEAD_ID_AES_256_GCM", ["Aes256Gcm", "aead-aes256-gcm", "hpke::aead::AesGcm256"]],
  ["HPKE_AEAD_ID_CHACHA20_POLY1305", ["ChaCha20Poly1305", "aead-chacha20-poly1305", "hpke::aead::ChaCha20Poly1305"]],
  ["HPKE_AEAD_ID_EXPORT_ONLY", ["ExportOnly", "aead-export-only", "hpke::aead::ExportOnlyAead"]],
]);

function dispatcher(name, family, rows, generics, types) {
  const enabled = rows.filter(row => row.backend && !(name === "sealing_aead" && row.exportOnly));
  const lines = ["macro_rules! dispatch_" + name + " {",
    "    ($" + family + ":expr, $callback:ident" + generics + " $(, $argument:expr)* $(,)?) => {{",
    "        match $" + family + " {"];
  for (const {feature, nativeType, variant, backend} of enabled) {
    lines.push('            #[cfg(feature = "' + feature + '")]',
      "            $crate::identifiers::" + nativeType + "::" + variant + " => {",
      "                $callback::<" + types(backend) + ">($($argument),*)", "            }");
  }
  if (enabled.length === rows.length) {
    lines.push("            #[cfg(not(all(",
      ...enabled.map(row => '                feature = "' + row.feature + '",'), "            )))]");
  }
  lines.push("            _ => Err($crate::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),",
    "        }", "    }};", "}", "");
  return lines;
}

function capabilities(rows) {
  return ["impl " + rows[0].nativeType + " {",
    "/// Availability of this registered component in the current build.",
    "pub const fn support(self) -> HpkeComponentSupport { match self {",
    ...rows.flatMap(({variant, feature}) => feature
      ? ['Self::' + variant + ' if cfg!(feature = "' + feature + '") => HpkeComponentSupport::Executable,'] : []),
    rows.map(row => "Self::" + row.variant).join(" | ") + " => HpkeComponentSupport::RegisteredUnavailable,",
    "} } }"];
}

function dimensions(id, read) {
  const dh = /^DHKEM_(P256|P384|P521|SECP256K1|X25519|X448)_HKDF_SHA[0-9]+$/u.exec(id);
  const curve = (name, field) => read("hpke", "HPKE_" + name + "_" + field + "_KEY_LEN");
  if (dh) {
    const pk = curve(dh[1], "PUBLIC");
    const sk = curve(dh[1], "PRIVATE");
    return [pk, sk, pk, sk];
  }
  if (id === "X_WING") {
    return ["768_PUBLIC_KEY", "SECRET_KEY", "768_CIPHERTEXT", "ENCAPS_SEED"]
      .map(key => read("x_wing", "X_WING_" + key + "_LEN"));
  }
  const lattice = /^(ML_KEM_(?:512|768|1024))(?:_(P256|P384))?$/u.exec(id);
  if (!lattice) throw new TypeError("unreviewed HPKE dimensions");
  const [, kem, hybrid] = lattice;
  const [pk, sk, ct, coins] = ["PUBLIC_KEY", "SECRET_KEY", "CIPHERTEXT", "ENCAPS_RANDOMNESS"]
    .map(key => read(kem.toLowerCase(), kem + "_" + key + "_LEN"));
  if (!hybrid) return [pk, sk, ct, coins];
  // Both hybrids encode a single 32-byte derivation seed. Their serialized
  // private keys differ from both standalone component keys.
  const point = curve(hybrid, "PUBLIC");
  return [pk + " + " + point, "32", ct + " + " + point, hybrid === "P256"
    ? "MLKEM768_P256_ENCAPSULATION_RANDOMNESS_LEN" : coins + " + " + curve(hybrid, "PRIVATE")];
}

function kemSizes(rows, modules) {
  const read = (module, field) => {
    byteReader(modules, module)(field);
    return "crypto_core::contract_constants::" + module + "::" + field;
  };
  const params = ["public_key", "private_key", "encapsulated_key", "encapsulation_randomness"];
  const lines = [...header,
    "/// ML-KEM randomness plus four independent P-256 scalar candidates.",
    '#[cfg(feature = "' + providers.get("HPKE_KEM_ID_ML_KEM_768_P256")[1] + '")]',
    "pub(crate) const MLKEM768_P256_ENCAPSULATION_RANDOMNESS_LEN: usize = " +
      read("ml_kem_768", "ML_KEM_768_ENCAPS_RANDOMNESS_LEN") + " + 4 * " + read("hpke", "HPKE_P256_PRIVATE_KEY_LEN") + ";",
    "#[derive(Clone, Copy)] pub(crate) struct KemParameters {",
    ...params.map(name => "pub(crate) " + name + "_len: usize,"), "}",
    "pub(crate) fn kem_parameters(kem: HpkeKemId) -> Result<KemParameters, CryptoError> { match kem {"];
  for (const {variant, valueName, feature, backend} of rows) {
    if (!backend) continue;
    const id = valueName.slice("HPKE_KEM_ID_".length);
    const widths = dimensions(id, read);
    lines.push('#[cfg(feature = "' + feature + '")]', "HpkeKemId::" + variant + " => {",
      "use hpke::{Kem, Serializable, hybrid_array::typenum::Unsigned};",
      "type Provider = " + backend.replace("$crate", "crate") + ";",
      ...["PublicKey", "PrivateKey", "EncappedKey"].map((type, index) =>
        "const _: [(); " + widths[index] + "] = [(); <<Provider as Kem>::" + type + " as Serializable>::OutputSize::USIZE];"),
      "Ok(KemParameters {", ...params.map((key, i) => key + "_len: " + widths[i] + ","), "}) }");
  }
  lines.push("_ => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM), } }",
    "impl HpkeSuite {",
    ...params.flatMap(key => ["/// Required " + key.replaceAll("_", " ") + " length in bytes for an executable suite.",
      "pub fn " + key + "_len(self) -> Result<usize, CryptoError> {",
      "require_executable_suite(self)?; Ok(kem_parameters(self.kem)?." + key + "_len) }"]), "}");
  return format(lines);
}

export function hpkeBackends(metadata) {
  const {families, scalarModules} = parseHpkeConstantsDescriptor(metadata, parseContractConstantsDescriptor(metadata));
  function components(type) {
    const family = families.get(".reallyme.crypto.v1." + type);
    return [...family.values.values()].map(({valueName, variant}) => {
      const binding = providers.get(valueName);
      if (!binding) return {nativeType: type, valueName, variant};
      const [expected, feature, backend] = binding;
      if (expected !== variant) throw new TypeError("HPKE backend binding changed");
      return {nativeType: type, valueName, variant, feature, backend, exportOnly: valueName === "HPKE_AEAD_ID_EXPORT_ONLY"};
    });
  }
  const kem = components("HpkeKemId");
  const kdf = components("HpkeKdfId");
  const aead = components("HpkeAeadId");
  if ([...kem, ...kdf, ...aead].filter(row => row.backend).length !== providers.size || aead.some(row => !row.backend)) {
    throw new TypeError("incomplete HPKE backend registry");
  }
  const support = [...header, ...capabilities(kem), ...capabilities(kdf), ...capabilities(aead),
    "impl HpkeSuite {", "/// Authentication tag length in bytes, or zero for export-only mode.",
    "pub const fn tag_len(self) -> usize { match self.aead {",
    ...aead.map(row => "HpkeAeadId::" + row.variant + " => " + (row.exportOnly ? "0" : "HPKE_AEAD_TAG_LEN") + ","),
    "} } }"];
  const dispatch = [...header, "",
    ...dispatcher("kem", "kem", kem, "", impl => impl),
    ...dispatcher("kdf", "kdf", kdf, ", $kem:ty", impl => "$kem, " + impl)];
  for (const kind of ["sealing", "export"]) {
    dispatch.push(...dispatcher(kind + "_aead", "aead", aead, ", $kdf:ty, $kem:ty", impl => impl + ", $kdf, $kem"));
  }
  return new Map([["availability.rs", format(support)], ["dispatch.rs", dispatch.join("\n")],
    ["kem_parameters.rs", kemSizes(kem, scalarModules)], ["kem_stack.rs", kemStack(metadata, kem)]]);
}

// Compressed and ordinary DHKEM use the same standalone curve profile.
// Hybrid operations retain lattice frames too, even for the smaller P-256.
function kemStack(metadata, kem) {
  const { methods } = stackProfiles(metadata);
  const lines = [...header, "// source: reallyme/crypto/sdk/v1/native_operations.proto", "",
    "use crate::{CryptoError, HpkeKemId};", "",
    "pub(crate) fn with_kem_stack<Kem: hpke::Kem, R>(",
    "operation: impl FnOnce() -> Result<R, CryptoError>,", ") -> Result<R, CryptoError> {",
    "// Bind to the backend type so no smaller runtime branch survives specialization.",
    "match HpkeKemId::try_from(Kem::KEM_ID)? {"];
  const direct = new Set(["DhKemSecp256k1HkdfSha256", "DhKemX25519HkdfSha256", "DhKemX448HkdfSha512",
    "DhKemX25519ElligatorHkdfSha256", "X25519Kyber768Draft00", "MlKem512", "MlKem768", "MlKem1024", "XWing"]);
  for (const {valueName, variant} of kem) {
    const curve = /^HPKE_KEM_ID_DHKEM_C?(P256_HKDF_SHA256|P384_HKDF_SHA384|P521_HKDF_SHA512)$/u.exec(valueName);
    const method = curve ? methods.get("KEY_ALGORITHM_" + curve[1].split("_")[0])
      : ["MlKem768P256", "MlKem1024P384"].includes(variant) ? "with_sensitive_large_stack" : undefined;
    if (!method && !direct.has(variant)) throw new TypeError("unreviewed HPKE stack provider");
    lines.push("HpkeKemId::" + variant + " => " + (method ? "crypto_core::" + method + "(operation)" : "operation()") + ",");
  }
  return format([...lines, "}", "}"]);
}
