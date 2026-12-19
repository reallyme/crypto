// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { ReallyMeSignatureKeyPair } from "./gen/sdk-models.js";
import type { ReallyMeSignatureAlgorithm } from "./gen/algorithms.js";
import { ReallyMeCryptoError } from "./errors.js";
import { signatureAlgorithmToProto } from "./gen/protoAlgorithms.js";
import {
  ensureByteArrayAtMost,
  ensureBytes,
  readIndependentProviderBytes,
  MAX_CRYPTO_INPUT_LENGTH,
  readIndependentByteArrayProperty,
} from "./validateBytes.js";
import { requireReallyMeWasmProvider, requireTrustedReallyMeWasmProvider } from "./wasmProvider.js";
import type { ReallyMeWasmProvider } from "./wasmProvider.js";
import { sizes, type Sizes } from "./gen/slhDsaParameters.js";

export {
  SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH,
  SLH_DSA_SHA2_128S_SECRET_KEY_LENGTH,
  SLH_DSA_SHA2_128S_SIGNATURE_LENGTH,
  SLH_DSA_SHA2_128S_KEYGEN_SEED_LENGTH,
} from "./gen/slhDsaParameters.js";

const readKeyPair = (
  value: unknown,
  widths: Sizes,
  inputs: ReadonlyArray<Uint8Array> = [],
): ReallyMeSignatureKeyPair => {
  const publicKey = readIndependentByteArrayProperty(value, "publicKey", widths.publicKey, inputs);
  const secretKey = readIndependentByteArrayProperty(
    value, "secretKey", widths.secretKey, [...inputs, publicKey],
  );
  return { publicKey, secretKey };
};

export const ReallyMeSlhDsa = {
  generateKeyPair(algorithm: ReallyMeSignatureAlgorithm): ReallyMeSignatureKeyPair {
    return ReallyMeSlhDsa.generateKeyPairWithProvider(requireReallyMeWasmProvider(), algorithm);
  },

  generateKeyPairWithProvider(
    provider: ReallyMeWasmProvider,
    algorithm: ReallyMeSignatureAlgorithm,
  ): ReallyMeSignatureKeyPair {
    requireTrustedReallyMeWasmProvider(provider);
    const widths = sizes(algorithm);
    const result = provider.slhDsaGenerateKeypair(signatureAlgorithmToProto(algorithm));
    return readKeyPair(result, widths);
  },

  /** Derives a keypair from the three equal-width FIPS 205 seed components. */
  deriveKeyPair(
    algorithm: ReallyMeSignatureAlgorithm,
    skSeed: Uint8Array,
    skPrf: Uint8Array,
    pkSeed: Uint8Array,
  ): ReallyMeSignatureKeyPair {
    return ReallyMeSlhDsa.deriveKeyPairWithProvider(
      requireReallyMeWasmProvider(), algorithm, skSeed, skPrf, pkSeed,
    );
  },

  deriveKeyPairWithProvider(
    provider: ReallyMeWasmProvider,
    algorithm: ReallyMeSignatureAlgorithm,
    skSeed: Uint8Array,
    skPrf: Uint8Array,
    pkSeed: Uint8Array,
  ): ReallyMeSignatureKeyPair {
    requireTrustedReallyMeWasmProvider(provider);
    const widths = sizes(algorithm);
    ensureBytes(skSeed, widths.seed);
    ensureBytes(skPrf, widths.seed);
    ensureBytes(pkSeed, widths.seed);
    const result = provider.slhDsaDeriveKeypair(signatureAlgorithmToProto(algorithm), skSeed, skPrf, pkSeed);
    return readKeyPair(result, widths, [skSeed, skPrf, pkSeed]);
  },

  sign(
    algorithm: ReallyMeSignatureAlgorithm,
    message: Uint8Array,
    secretKey: Uint8Array,
  ): Uint8Array {
    return ReallyMeSlhDsa.signWithProvider(requireReallyMeWasmProvider(), algorithm, message, secretKey);
  },

  signWithProvider(
    provider: ReallyMeWasmProvider,
    algorithm: ReallyMeSignatureAlgorithm,
    message: Uint8Array,
    secretKey: Uint8Array,
  ): Uint8Array {
    requireTrustedReallyMeWasmProvider(provider);
    const widths = sizes(algorithm);
    ensureByteArrayAtMost(message, MAX_CRYPTO_INPUT_LENGTH);
    ensureBytes(secretKey, widths.secretKey);
    const result = provider.slhDsaSign(signatureAlgorithmToProto(algorithm), secretKey, message);
    return readIndependentProviderBytes(result, widths.signature, [secretKey, message]);
  },

  verify(
    algorithm: ReallyMeSignatureAlgorithm,
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): void {
    ReallyMeSlhDsa.verifyWithProvider(requireReallyMeWasmProvider(), algorithm, signature, message, publicKey);
  },

  verifyWithProvider(
    provider: ReallyMeWasmProvider,
    algorithm: ReallyMeSignatureAlgorithm,
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): void {
    requireTrustedReallyMeWasmProvider(provider);
    const widths = sizes(algorithm);
    ensureBytes(signature, widths.signature);
    ensureBytes(publicKey, widths.publicKey);
    ensureByteArrayAtMost(message, MAX_CRYPTO_INPUT_LENGTH);
    const result = provider.slhDsaVerify(signatureAlgorithmToProto(algorithm), publicKey, message, signature);
    if (result !== undefined) {
      throw new ReallyMeCryptoError("provider-failure");
    }
  },
};
