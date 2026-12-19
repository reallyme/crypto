// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { checkedList } from "./validateList.js";
import { reflect } from "@bufbuild/protobuf/reflect";
import { create, type DescEnum } from "@bufbuild/protobuf";
import { ReallyMeCryptoError } from "./errors.js";
import { matchesFamily } from "./gen/providerFamily.js";
import {
  CryptoAlgorithmIdentifierSchema,
  HpkeAeadIdSchema,
  HpkeKdfIdSchema,
  HpkeKemIdSchema,
  HpkeSuiteIdentifierSchema,
} from "./proto/generated/reallyme/crypto/v1/crypto_pb.js";
import type {
  CryptoAlgorithmIdentifier,
  CryptoProviderCapability,
} from "./proto/generated/reallyme/crypto/v1/crypto_pb.js";

import type { ReallyMeProviderCapability } from "./gen/sdk-models.js";

// Match declared numbers, never ranges. The schema reserves gaps for new suites.
const declaredSelector = (schema: DescEnum, code: unknown): boolean =>
  code !== 0 && schema.values.some((entry) => entry.number === code);

export const requireIdentifier = (
  identifier: CryptoAlgorithmIdentifier | undefined,
): CryptoAlgorithmIdentifier => {
  // Never return the caller's mutable oneof after checking its discriminator.
  try {
    const selected = identifier?.algorithm;
    if (!selected || identifier?.$unknown?.length) throw new ReallyMeCryptoError("invalid-input");
    const { case: kind, value } = selected;
    if (kind === "hpkeSuite") {
      const { kem, kdf, aead, $unknown } = value;
      if (!$unknown?.length && declaredSelector(HpkeKemIdSchema, kem) &&
          declaredSelector(HpkeKdfIdSchema, kdf) && declaredSelector(HpkeAeadIdSchema, aead)) {
        return create(CryptoAlgorithmIdentifierSchema, {
          algorithm: { case: kind, value: create(HpkeSuiteIdentifierSchema, { kem, kdf, aead }) },
        });
      }
    } else if (kind !== undefined) {
      const field = CryptoAlgorithmIdentifierSchema.fields.find((item) => item.localName === kind);
      if (field?.fieldKind === "enum" && declaredSelector(field.enum, value)) {
        const snapshot = create(CryptoAlgorithmIdentifierSchema);
        reflect(CryptoAlgorithmIdentifierSchema, snapshot).set(field, value);
        return snapshot;
      }
    }
  } catch {
    // Accessors and malformed messages cannot expose arbitrary exception text.
    throw new ReallyMeCryptoError("invalid-input");
  }
  throw new ReallyMeCryptoError("invalid-input");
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
