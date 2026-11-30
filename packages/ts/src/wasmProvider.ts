// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { ReallyMeCryptoError } from "./errors.js";
import type { ReallyMeCryptoErrorCode } from "./errors.js";
import { bundledWasmFunctions, verifyBundledWasmModule } from "./verifyBundledWasmModule.js";

type GenerateKeypairFn = () => unknown;
type GenerateKeypairFromSeedFn = (seed: Uint8Array) => unknown;
type Argon2idFn = (kdfVersion: number, secret: Uint8Array, salt: Uint8Array) => unknown;
type KmacFn = (
  key: Uint8Array,
  context: Uint8Array,
  customization: Uint8Array,
  outputLength: number,
) => unknown;
type AeadFn = (
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  text: Uint8Array,
) => unknown;
type TwoByteArraysFn = (first: Uint8Array, second: Uint8Array) => unknown;
type KeyWrapFn = TwoByteArraysFn;
type SignatureSignFn = (secretKey: Uint8Array, message: Uint8Array) => unknown;
type SignatureVerifyFn = (
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
) => unknown;
type RsaPkcs1v15VerifyFn = (
  publicKeyDer: Uint8Array,
  publicKeyEncoding: number,
  hashSuite: number,
  message: Uint8Array,
  signature: Uint8Array,
) => unknown;
type RsaPssVerifyFn = (
  publicKeyDer: Uint8Array,
  publicKeyEncoding: number,
  messageHashSuite: number,
  mgf1HashSuite: number,
  saltLength: number,
  message: Uint8Array,
  signature: Uint8Array,
) => unknown;
type HpkeOpenFn = (
  suite: number,
  recipientSecretKey: Uint8Array,
  encapsulatedKey: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
) => unknown;
type HpkeSealFn = (
  suite: number,
  recipientPublicKey: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
) => unknown;
type DeriveKeypairFn = (secretKey: Uint8Array) => unknown;
type SlhDsaDeriveKeypairFn = (
  skSeed: Uint8Array,
  skPrf: Uint8Array,
  pkSeed: Uint8Array,
) => unknown;
type EncapsulateFn = (publicKey: Uint8Array) => unknown;
type DecapsulateFn = (ciphertext: Uint8Array, secretKey: Uint8Array) => unknown;
type BytesToBytesFn = (bytes: Uint8Array) => unknown;
type WasmArgument = Uint8Array | number | string;
type WasmCallable = (...args: ReadonlyArray<WasmArgument>) => unknown;

const enum WasmErrorCode {
  InvalidInput = 1,
  InvalidSignature = 2,
  AuthenticationFailed = 3,
  ProviderFailure = 4,
  UnsupportedAlgorithm = 5,
}

export type ReallyMeWasmProvider = Readonly<{
  processOperationResponse: BytesToBytesFn;
  processOperationResponseJson: BytesToBytesFn;
  aes128GcmSeal: AeadFn;
  aes128GcmOpen: AeadFn;
  aes192GcmSeal: AeadFn;
  aes192GcmOpen: AeadFn;
  aes256GcmSeal: AeadFn;
  aes256GcmOpen: AeadFn;
  aes256GcmSivSeal: AeadFn;
  aes256GcmSivOpen: AeadFn;
  chacha20Poly1305Seal: AeadFn;
  chacha20Poly1305Open: AeadFn;
  xchacha20Poly1305Seal: AeadFn;
  xchacha20Poly1305Open: AeadFn;
  aes128KwWrapKey: KeyWrapFn;
  aes128KwUnwrapKey: KeyWrapFn;
  aes192KwWrapKey: KeyWrapFn;
  aes192KwUnwrapKey: KeyWrapFn;
  aes256KwWrapKey: KeyWrapFn;
  aes256KwUnwrapKey: KeyWrapFn;
  argon2idDeriveKey: Argon2idFn;
  kmac256Derive: KmacFn;
  hpkeSealBase: HpkeSealFn;
  hpkeOpenBase: HpkeOpenFn;
  mlDsa44GenerateKeypair: GenerateKeypairFn;
  mlDsa44DeriveKeypair: GenerateKeypairFromSeedFn;
  mlDsa44Sign: SignatureSignFn;
  mlDsa44Verify: SignatureVerifyFn;
  mlDsa65GenerateKeypair: GenerateKeypairFn;
  mlDsa65DeriveKeypair: GenerateKeypairFromSeedFn;
  mlDsa65Sign: SignatureSignFn;
  mlDsa65Verify: SignatureVerifyFn;
  mlDsa87GenerateKeypair: GenerateKeypairFn;
  mlDsa87DeriveKeypair: GenerateKeypairFromSeedFn;
  mlDsa87Sign: SignatureSignFn;
  mlDsa87Verify: SignatureVerifyFn;
  mlKem512GenerateKeypair: GenerateKeypairFn;
  mlKem512DeriveKeypair: GenerateKeypairFromSeedFn;
  mlKem512Encapsulate: EncapsulateFn;
  mlKem512Decapsulate: DecapsulateFn;
  mlKem768GenerateKeypair: GenerateKeypairFn;
  mlKem768DeriveKeypair: GenerateKeypairFromSeedFn;
  mlKem768Encapsulate: EncapsulateFn;
  mlKem768Decapsulate: DecapsulateFn;
  mlKem1024GenerateKeypair: GenerateKeypairFn;
  mlKem1024DeriveKeypair: GenerateKeypairFromSeedFn;
  mlKem1024Encapsulate: EncapsulateFn;
  mlKem1024Decapsulate: DecapsulateFn;
  slhDsaGenerateKeypair: (suite: number) => unknown;
  slhDsaDeriveKeypair: (suite: number, skSeed: Uint8Array, skPrf: Uint8Array, pkSeed: Uint8Array) => unknown;
  slhDsaSign: (suite: number, secretKey: Uint8Array, message: Uint8Array) => unknown;
  slhDsaVerify: (suite: number, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array) => unknown;
  slhDsaSha2128sGenerateKeypair: GenerateKeypairFn;
  slhDsaSha2128sDeriveKeypair: SlhDsaDeriveKeypairFn;
  slhDsaSha2128sSign: SignatureSignFn;
  slhDsaSha2128sVerify: SignatureVerifyFn;
  rsaVerifyPkcs1v15: RsaPkcs1v15VerifyFn;
  rsaVerifyPss: RsaPssVerifyFn;
  xWing768GenerateKeypair: GenerateKeypairFn;
  xWing768DeriveKeypair: DeriveKeypairFn;
  xWing768Encapsulate: EncapsulateFn;
  xWing768Decapsulate: DecapsulateFn;
}>;

let installedProvider: ReallyMeWasmProvider | undefined;
const poisonedModules = new WeakSet<object>();
const trustedProviders = new WeakSet<object>();

const isWasmRuntimeError = (error: unknown): boolean => {
  const wasm: unknown = Reflect.get(globalThis, "WebAssembly");
  if (typeof wasm !== "object" || wasm === null) {
    return false;
  }
  const runtimeError: unknown = Reflect.get(wasm, "RuntimeError");
  return typeof runtimeError === "function" && error instanceof runtimeError;
};

const requireObject = (module: unknown): object => {
  if (typeof module !== "object" || module === null) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return module;
};

const requireFunction = (module: object, name: string): WasmCallable => {
  let candidate: unknown;
  try {
    const descriptor = Object.getOwnPropertyDescriptor(module, name);
    candidate = descriptor?.get === undefined ? descriptor?.value : Reflect.get(module, name);
  } catch {
    throw new ReallyMeCryptoError("provider-failure");
  }
  if (typeof candidate !== "function") {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return (...args: ReadonlyArray<WasmArgument>): unknown => {
    if (poisonedModules.has(module)) {
      throw new ReallyMeCryptoError("provider-failure");
    }
    try {
      return candidate(...args);
    } catch (error: unknown) {
      if (isWasmRuntimeError(error)) {
        // A trap can leave WASM state inconsistent. All wrappers built from
        // that module fail closed for the remainder of the process.
        poisonedModules.add(module);
      }
      throw new ReallyMeCryptoError(wasmErrorCode(error));
    }
  };
};

const wasmErrorCode = (error: unknown): ReallyMeCryptoErrorCode => {
  switch (error) {
    case WasmErrorCode.InvalidInput:
      return "invalid-input";
    case WasmErrorCode.InvalidSignature:
      return "invalid-signature";
    case WasmErrorCode.AuthenticationFailed:
      return "authentication-failed";
    case WasmErrorCode.UnsupportedAlgorithm:
      return "unsupported-algorithm";
    case WasmErrorCode.ProviderFailure:
    default:
      return "provider-failure";
  }
};

const function0 = (module: object, name: string): GenerateKeypairFn => {
  const callable = requireFunction(module, name);
  return (): unknown => callable();
};

const function1 = (module: object, name: string): DeriveKeypairFn => {
  const callable = requireFunction(module, name);
  return (first: Uint8Array): unknown => callable(first);
};

const function2 = (module: object, name: string): TwoByteArraysFn => {
  const callable = requireFunction(module, name);
  return (first: Uint8Array, second: Uint8Array): unknown => callable(first, second);
};

const function3 = (module: object, name: string): SignatureVerifyFn => {
  const callable = requireFunction(module, name);
  return (first: Uint8Array, second: Uint8Array, third: Uint8Array): unknown =>
    callable(first, second, third);
};

const deriveSlhDsaFunction3 = (
  module: object,
  name: string,
): SlhDsaDeriveKeypairFn => {
  const callable = requireFunction(module, name);
  return (skSeed: Uint8Array, skPrf: Uint8Array, pkSeed: Uint8Array): unknown =>
    callable(skSeed, skPrf, pkSeed);
};

const function4 = (module: object, name: string): AeadFn => {
  const callable = requireFunction(module, name);
  return (
    first: Uint8Array,
    second: Uint8Array,
    third: Uint8Array,
    fourth: Uint8Array,
  ): unknown => callable(first, second, third, fourth);
};

const argon2idFunction = (module: object, name: string): Argon2idFn => {
  const callable = requireFunction(module, name);
  return (kdfVersion: number, secret: Uint8Array, salt: Uint8Array): unknown =>
    callable(kdfVersion, secret, salt);
};

const kmacFunction = (module: object, name: string): KmacFn => {
  const callable = requireFunction(module, name);
  return (
    key: Uint8Array,
    context: Uint8Array,
    customization: Uint8Array,
    outputLength: number,
  ): unknown => callable(key, context, customization, outputLength);
};

const hpkeSealFunction = (module: object, name: string): HpkeSealFn => {
  const callable = requireFunction(module, name);
  return (
    suite: number,
    recipientPublicKey: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    plaintext: Uint8Array,
  ): unknown => callable(suite, recipientPublicKey, info, aad, plaintext);
};

const hpkeOpenFunction = (module: object, name: string): HpkeOpenFn => {
  const callable = requireFunction(module, name);
  return (
    suite: number,
    recipientSecretKey: Uint8Array,
    encapsulatedKey: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    ciphertext: Uint8Array,
  ): unknown => callable(suite, recipientSecretKey, encapsulatedKey, info, aad, ciphertext);
};

const rsaPkcs1v15VerifyFunction = (
  module: object,
  name: string,
): RsaPkcs1v15VerifyFn => {
  const callable = requireFunction(module, name);
  return (
    publicKeyDer: Uint8Array,
    publicKeyEncoding: number,
    hashSuite: number,
    message: Uint8Array,
    signature: Uint8Array,
  ): unknown => callable(publicKeyDer, publicKeyEncoding, hashSuite, message, signature);
};

const rsaPssVerifyFunction = (module: object, name: string): RsaPssVerifyFn => {
  const callable = requireFunction(module, name);
  return (
    publicKeyDer: Uint8Array,
    publicKeyEncoding: number,
    messageHashSuite: number,
    mgf1HashSuite: number,
    saltLength: number,
    message: Uint8Array,
    signature: Uint8Array,
  ): unknown =>
    callable(
      publicKeyDer,
      publicKeyEncoding,
      messageHashSuite,
      mgf1HashSuite,
      saltLength,
      message,
      signature,
    );
};

/** Bind callables after the caller establishes module ownership; tests exercise this boundary directly. */
export const createWasmProviderFromModule = (module: unknown): ReallyMeWasmProvider => {
  const providerModule = requireObject(module);
  return {
    processOperationResponse: function1(providerModule, "processOperationResponse"),
    processOperationResponseJson: function1(providerModule, "processOperationResponseJson"),
    aes128GcmSeal: function4(providerModule, "aes128GcmSeal"),
    aes128GcmOpen: function4(providerModule, "aes128GcmOpen"),
    aes192GcmSeal: function4(providerModule, "aes192GcmSeal"),
    aes192GcmOpen: function4(providerModule, "aes192GcmOpen"),
    aes256GcmSeal: function4(providerModule, "aes256GcmSeal"),
    aes256GcmOpen: function4(providerModule, "aes256GcmOpen"),
    aes256GcmSivSeal: function4(providerModule, "aes256GcmSivSeal"),
    aes256GcmSivOpen: function4(providerModule, "aes256GcmSivOpen"),
    chacha20Poly1305Seal: function4(providerModule, "chacha20Poly1305Seal"),
    chacha20Poly1305Open: function4(providerModule, "chacha20Poly1305Open"),
    xchacha20Poly1305Seal: function4(providerModule, "xchacha20Poly1305Seal"),
    xchacha20Poly1305Open: function4(providerModule, "xchacha20Poly1305Open"),
    aes128KwWrapKey: function2(providerModule, "aes128KwWrapKey"),
    aes128KwUnwrapKey: function2(providerModule, "aes128KwUnwrapKey"),
    aes192KwWrapKey: function2(providerModule, "aes192KwWrapKey"),
    aes192KwUnwrapKey: function2(providerModule, "aes192KwUnwrapKey"),
    aes256KwWrapKey: function2(providerModule, "aes256KwWrapKey"),
    aes256KwUnwrapKey: function2(providerModule, "aes256KwUnwrapKey"),
    argon2idDeriveKey: argon2idFunction(providerModule, "argon2idDeriveKey"),
    kmac256Derive: kmacFunction(providerModule, "kmac256Derive"),
    hpkeSealBase: hpkeSealFunction(providerModule, "hpkeSealBase"),
    hpkeOpenBase: hpkeOpenFunction(providerModule, "hpkeOpenBase"),
    mlDsa44GenerateKeypair: function0(providerModule, "mlDsa44GenerateKeypair"),
    mlDsa44DeriveKeypair: function1(providerModule, "mlDsa44DeriveKeypair"),
    mlDsa44Sign: function2(providerModule, "mlDsa44Sign"),
    mlDsa44Verify: function3(providerModule, "mlDsa44Verify"),
    mlDsa65GenerateKeypair: function0(providerModule, "mlDsa65GenerateKeypair"),
    mlDsa65DeriveKeypair: function1(providerModule, "mlDsa65DeriveKeypair"),
    mlDsa65Sign: function2(providerModule, "mlDsa65Sign"),
    mlDsa65Verify: function3(providerModule, "mlDsa65Verify"),
    mlDsa87GenerateKeypair: function0(providerModule, "mlDsa87GenerateKeypair"),
    mlDsa87DeriveKeypair: function1(providerModule, "mlDsa87DeriveKeypair"),
    mlDsa87Sign: function2(providerModule, "mlDsa87Sign"),
    mlDsa87Verify: function3(providerModule, "mlDsa87Verify"),
    mlKem512GenerateKeypair: function0(providerModule, "mlKem512GenerateKeypair"),
    mlKem512DeriveKeypair: function1(providerModule, "mlKem512DeriveKeypair"),
    mlKem512Encapsulate: function1(providerModule, "mlKem512Encapsulate"),
    mlKem512Decapsulate: function2(providerModule, "mlKem512Decapsulate"),
    mlKem768GenerateKeypair: function0(providerModule, "mlKem768GenerateKeypair"),
    mlKem768DeriveKeypair: function1(providerModule, "mlKem768DeriveKeypair"),
    mlKem768Encapsulate: function1(providerModule, "mlKem768Encapsulate"),
    mlKem768Decapsulate: function2(providerModule, "mlKem768Decapsulate"),
    mlKem1024GenerateKeypair: function0(providerModule, "mlKem1024GenerateKeypair"),
    mlKem1024DeriveKeypair: function1(providerModule, "mlKem1024DeriveKeypair"),
    mlKem1024Encapsulate: function1(providerModule, "mlKem1024Encapsulate"),
    mlKem1024Decapsulate: function2(providerModule, "mlKem1024Decapsulate"),
    slhDsaGenerateKeypair: requireFunction(providerModule, "slhDsaGenerateKeypair"),
    slhDsaDeriveKeypair: requireFunction(providerModule, "slhDsaDeriveKeypair"),
    slhDsaSign: requireFunction(providerModule, "slhDsaSign"),
    slhDsaVerify: requireFunction(providerModule, "slhDsaVerify"),
    slhDsaSha2128sGenerateKeypair: function0(
      providerModule,
      "slhDsaSha2128sGenerateKeypair",
    ),
    slhDsaSha2128sDeriveKeypair: deriveSlhDsaFunction3(
      providerModule,
      "slhDsaSha2128sDeriveKeypair",
    ),
    slhDsaSha2128sSign: function2(providerModule, "slhDsaSha2128sSign"),
    slhDsaSha2128sVerify: function3(providerModule, "slhDsaSha2128sVerify"),
    rsaVerifyPkcs1v15: rsaPkcs1v15VerifyFunction(
      providerModule,
      "rsaVerifyPkcs1v15",
    ),
    rsaVerifyPss: rsaPssVerifyFunction(providerModule, "rsaVerifyPss"),
    xWing768GenerateKeypair: function0(providerModule, "xWing768GenerateKeypair"),
    xWing768DeriveKeypair: function1(providerModule, "xWing768DeriveKeypair"),
    xWing768Encapsulate: function1(providerModule, "xWing768Encapsulate"),
    xWing768Decapsulate: function2(providerModule, "xWing768Decapsulate"),
  };
};

/** Build a provider only from the package-owned and initialized WASM module. */
export const createReallyMeWasmProvider = (module: unknown): ReallyMeWasmProvider => {
  const providerModule = requireObject(module);
  // Static named imports keep the package-owned glue in the bundler graph.
  // Compare every callable before global installation so a structural copy
  // cannot replace a verification hook with a no-op.
  if (!verifyBundledWasmModule(providerModule)) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  try {
    // A data-independent call rejects an uninitialized WASM instance before
    // the install-once slot becomes visible to package-global facades.
    requireFunction(bundledWasmFunctions, "aes128GcmOpen")(
      new Uint8Array(0),
      new Uint8Array(0),
      new Uint8Array(0),
      new Uint8Array(0),
    );
  } catch (error: unknown) {
    if (error instanceof ReallyMeCryptoError && error.code === "invalid-input") {
      const provider = Object.freeze(createWasmProviderFromModule(bundledWasmFunctions));
      trustedProviders.add(provider);
      return provider;
    }
    throw new ReallyMeCryptoError("provider-failure");
  }
  throw new ReallyMeCryptoError("provider-failure");
};

/** A structural copy cannot be used as an explicit facade provider. */
export const requireTrustedReallyMeWasmProvider = (
  provider: ReallyMeWasmProvider,
): ReallyMeWasmProvider => {
  if (!trustedProviders.has(provider)) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return provider;
};

export const installReallyMeWasmProvider = (module: unknown): void => {
  if (installedProvider !== undefined) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  installedProvider = createReallyMeWasmProvider(module);
};

export const requireReallyMeWasmProvider = (): ReallyMeWasmProvider => {
  if (installedProvider === undefined) {
    throw new ReallyMeCryptoError("provider-failure");
  }
  return installedProvider;
};
