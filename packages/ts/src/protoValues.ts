// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { checkedList } from "./validateList.js";
import type { DescEnum } from "@bufbuild/protobuf";
import { ReallyMeCryptoError } from "./errors.js";
import { consistentVerification, matchesFamily } from "./gen/providerFamily.js";
import { validatedWireError } from "./gen/wireErrors.js";
import {
  CryptoAlgorithmIdentifierSchema,
  HpkeAeadIdSchema,
  HpkeKdfIdSchema,
  HpkeKemIdSchema,
} from "./proto/generated/reallyme/crypto/v1/crypto_pb.js";
import type {
  CryptoAlgorithmIdentifier,
  CryptoProviderCapability,
  CryptoVerificationResult,
} from "./proto/generated/reallyme/crypto/v1/crypto_pb.js";

import type { ReallyMeProviderCapability } from "./gen/sdk-models.js";

// Match declared numbers, never ranges. The schema reserves gaps for new suites.
const declaredSelector = (schema: DescEnum, code: unknown): boolean =>
  code !== 0 && schema.values.some((entry) => entry.number === code);

export const requireIdentifier = (
  identifier: CryptoAlgorithmIdentifier | undefined,
): CryptoAlgorithmIdentifier => {
  const selected = identifier?.algorithm;
  if (identifier !== undefined && selected?.case !== undefined) {
    if (selected.case === "hpkeSuite") {
      const suite = selected.value;
      if (declaredSelector(HpkeKemIdSchema, suite?.kem) &&
          declaredSelector(HpkeKdfIdSchema, suite?.kdf) &&
          declaredSelector(HpkeAeadIdSchema, suite?.aead)) {
        return identifier;
      }
    } else {
      const field = CryptoAlgorithmIdentifierSchema.fields.find((item) => item.localName === selected.case);
      if (field?.fieldKind === "enum" && declaredSelector(field.enum, selected.value)) {
        return identifier;
      }
    }
  }
  throw new ReallyMeCryptoError("invalid-input");
};

export const validateVerification = (value: CryptoVerificationResult): CryptoVerificationResult => {
  if (value == null || !consistentVerification(value)) throw new ReallyMeCryptoError("invalid-input");
  requireIdentifier(value.algorithm);
  if (value.error !== undefined && (value.error === null || validatedWireError(value.error) === undefined)) {
    throw new ReallyMeCryptoError("invalid-input");
  }
  return value;
};

// Both directions accept JavaScript callers. Check before copying so strings
// cannot become lists of characters and truthy values cannot claim Rust support.
export const capabilityFields = (
  value: ReallyMeProviderCapability | CryptoProviderCapability,
): Omit<ReallyMeProviderCapability, "status" | "providerNames"> & { providerNames: string[] } => {
  if (value == null) throw new ReallyMeCryptoError("invalid-input");
  const { family, providerNames, usesRust } = value;
  const algorithm = requireIdentifier(value.algorithm);
  if (!matchesFamily(algorithm, family) || typeof usesRust !== "boolean") {
    throw new ReallyMeCryptoError("invalid-input");
  }
  const names = checkedList(providerNames, (name) => {
    if (typeof name !== "string") throw new ReallyMeCryptoError("invalid-input");
    return name;
  });
  return { algorithm, family, providerNames: names, usesRust };
};
