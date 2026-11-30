// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import type { ReallyMeSignatureAlgorithm } from "./algorithms.js";
import { ReallyMeCryptoError } from "./errors.js";
import { signatureAlgorithmToProto } from "./protoAlgorithms.js";
import {
  ensureByteArrayAtMost,
  ensureBytes,
  ensureIndependentByteArray,
  MAX_CRYPTO_INPUT_LENGTH,
  readIndependentByteArrayProperty,
} from "./validateBytes.js";
import { requireReallyMeWasmProvider, requireTrustedReallyMeWasmProvider } from "./wasmProvider.js";
import type { ReallyMeWasmProvider } from "./wasmProvider.js";

export const SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH = 32;
export const SLH_DSA_SHA2_128S_SECRET_KEY_LENGTH = 64;
export const SLH_DSA_SHA2_128S_SIGNATURE_LENGTH = 7_856;
export const SLH_DSA_SHA2_128S_KEYGEN_SEED_LENGTH = 16;

export type ReallyMeSlhDsaKeyPair = Readonly<{
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}>;

type Sizes = Readonly<{ seed: number; publicKey: number; secretKey: number; signature: number }>;

const sizes = (algorithm: ReallyMeSignatureAlgorithm): Sizes => {
  switch (algorithm) {
    case "SLH-DSA-SHA2-128s":
    case "SLH-DSA-SHAKE-128s":
      return { seed: 16, publicKey: 32, secretKey: 64, signature: 7_856 };
    case "SLH-DSA-SHA2-128f":
    case "SLH-DSA-SHAKE-128f":
      return { seed: 16, publicKey: 32, secretKey: 64, signature: 17_088 };
    case "SLH-DSA-SHA2-192s":
    case "SLH-DSA-SHAKE-192s":
      return { seed: 24, publicKey: 48, secretKey: 96, signature: 16_224 };
    case "SLH-DSA-SHA2-192f":
    case "SLH-DSA-SHAKE-192f":
      return { seed: 24, publicKey: 48, secretKey: 96, signature: 35_664 };
    case "SLH-DSA-SHA2-256s":
    case "SLH-DSA-SHAKE-256s":
      return { seed: 32, publicKey: 64, secretKey: 128, signature: 29_792 };
    case "SLH-DSA-SHA2-256f":
    case "SLH-DSA-SHAKE-256f":
      return { seed: 32, publicKey: 64, secretKey: 128, signature: 49_856 };
    default:
      throw new ReallyMeCryptoError("unsupported-algorithm");
  }
};

const readKeyPair = (
  value: unknown,
  widths: Sizes,
  inputs: ReadonlyArray<Uint8Array> = [],
): ReallyMeSlhDsaKeyPair => {
  const publicKey = readIndependentByteArrayProperty(value, "publicKey", widths.publicKey, inputs);
  const secretKey = readIndependentByteArrayProperty(
    value, "secretKey", widths.secretKey, [...inputs, publicKey],
  );
  return { publicKey, secretKey };
};

const readSignature = (
  value: unknown,
  length: number,
  inputs: ReadonlyArray<Uint8Array>,
): Uint8Array => {
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  ensureIndependentByteArray(value, inputs);
  return value;
};

export const ReallyMeSlhDsa = {
  generateKeyPair(algorithm: ReallyMeSignatureAlgorithm): ReallyMeSlhDsaKeyPair {
    return ReallyMeSlhDsa.generateKeyPairWithProvider(requireReallyMeWasmProvider(), algorithm);
  },

  generateKeyPairWithProvider(
    provider: ReallyMeWasmProvider,
    algorithm: ReallyMeSignatureAlgorithm,
  ): ReallyMeSlhDsaKeyPair {
    requireTrustedReallyMeWasmProvider(provider);
    const widths = sizes(algorithm);
    const result = algorithm === "SLH-DSA-SHA2-128s"
      ? provider.slhDsaSha2128sGenerateKeypair()
      : provider.slhDsaGenerateKeypair(signatureAlgorithmToProto(algorithm));
    return readKeyPair(result, widths);
  },

  /** Derives a keypair from the three equal-width FIPS 205 seed components. */
  deriveKeyPair(
    algorithm: ReallyMeSignatureAlgorithm,
    skSeed: Uint8Array,
    skPrf: Uint8Array,
    pkSeed: Uint8Array,
  ): ReallyMeSlhDsaKeyPair {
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
  ): ReallyMeSlhDsaKeyPair {
    requireTrustedReallyMeWasmProvider(provider);
    const widths = sizes(algorithm);
    ensureBytes(skSeed, widths.seed);
    ensureBytes(skPrf, widths.seed);
    ensureBytes(pkSeed, widths.seed);
    const result = algorithm === "SLH-DSA-SHA2-128s"
      ? provider.slhDsaSha2128sDeriveKeypair(skSeed, skPrf, pkSeed)
      : provider.slhDsaDeriveKeypair(signatureAlgorithmToProto(algorithm), skSeed, skPrf, pkSeed);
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
    const result = algorithm === "SLH-DSA-SHA2-128s"
      ? provider.slhDsaSha2128sSign(secretKey, message)
      : provider.slhDsaSign(signatureAlgorithmToProto(algorithm), secretKey, message);
    return readSignature(result, widths.signature, [secretKey, message]);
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
    const result = algorithm === "SLH-DSA-SHA2-128s"
      ? provider.slhDsaSha2128sVerify(publicKey, message, signature)
      : provider.slhDsaVerify(signatureAlgorithmToProto(algorithm), publicKey, message, signature);
    if (result !== undefined) {
      throw new ReallyMeCryptoError("provider-failure");
    }
  },
};

export const deriveSlhDsaSha2128sKeypairForTest = (
  skSeed: Uint8Array,
  skPrf: Uint8Array,
  pkSeed: Uint8Array,
): ReallyMeSlhDsaKeyPair => ReallyMeSlhDsa.deriveKeyPair("SLH-DSA-SHA2-128s", skSeed, skPrf, pkSeed);

export const deriveSlhDsaSha2128sKeypairWithProviderForTest = (
  provider: ReallyMeWasmProvider,
  skSeed: Uint8Array,
  skPrf: Uint8Array,
  pkSeed: Uint8Array,
): ReallyMeSlhDsaKeyPair =>
  ReallyMeSlhDsa.deriveKeyPairWithProvider(provider, "SLH-DSA-SHA2-128s", skSeed, skPrf, pkSeed);
