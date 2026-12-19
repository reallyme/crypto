// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Android and JVM use the lite runtime, which has no reflective JsonFormat.
// Emit direct accessors so field presence and spelling follow the same schema
// even after R8 renames the implementation classes.
export function kotlinJwk(notice, sdk, entries) {
  const fields = entries.slice(0, -1);
  const setter = key => "set" + key[0].toUpperCase() + key.slice(1);
  const has = key => "has" + key[0].toUpperCase() + key.slice(1) + "()";
  const document = sdk.map(f => "    public val " + f.property + ": " + f.type + ",").join("\n");
  const assignments = sdk.map(f => {
    const key = f.name === "usage" ? "usage" : f.property;
    return f.type.endsWith("?")
      ? "        " + f.property + "?.let { fields." + setter(key) + "(it) }"
      : "        fields." + setter(key) + "(" + f.property + ")";
  }).join("\n");
  const output = fields.map(([key, wire]) =>
    "        if (fields." + has(key) + ") result.addProperty(" + wire + ", fields." + key + ")").join("\n");
  const presence = fields.map(([key, wire]) =>
    "        if (fields." + has(key) + " && " + wire + " !in allowed) invalid()").join("\n");
  const parse = fields.map(([key, wire]) =>
    "                " + wire + " -> fields." + setter(key) + "(value.asString)").join("\n");
  return notice + `package me.really.crypto

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import com.google.gson.JsonParser
import me.really.crypto.v1.PublicJwkJsonFields
import me.really.crypto.v1.PublicJwksJsonFields

public data class ReallyMeJwkDocument(
    public val algorithm: ReallyMeJwkAlgorithm,
${document}
) {
    internal fun jsonFields(): PublicJwkJsonFields {
        val fields = PublicJwkJsonFields.newBuilder()
${assignments}
        return fields.build()
    }
}

internal object JwkProtoJson {
    private fun invalid(): Nothing = throw ReallyMeCryptoException.InvalidInput()

    fun encode(fields: PublicJwkJsonFields): String {
        val result = JsonObject()
${output}
        return result.toString()
    }

    fun checkMembers(fields: PublicJwkJsonFields, allowed: Set<String>) {
${presence}
    }

    private fun root(canonical: String): JsonObject {
        val element =
            try {
                JsonParser.parseString(canonical)
            } catch (_: JsonParseException) {
                invalid()
            }
        if (!element.isJsonObject) invalid()
        return element.asJsonObject
    }

    fun decode(canonical: String): PublicJwkJsonFields = key(root(canonical))

    fun decodeSet(canonical: String, maximum: Int): PublicJwksJsonFields {
        val document = root(canonical)
        if (document.size() > JwkLimits.MAX_MEMBERS) invalid()
        val array = document.get(JwkNames.KEYS) ?: invalid()
        if (!array.isJsonArray || array.asJsonArray.size() > maximum) invalid()
        val result = PublicJwksJsonFields.newBuilder()
        for (entry in array.asJsonArray) result.addKeys(key(entry))
        return result.build()
    }

    private fun key(element: JsonElement): PublicJwkJsonFields {
        if (!element.isJsonObject || element.asJsonObject.size() > JwkLimits.MAX_MEMBERS) invalid()
        val fields = PublicJwkJsonFields.newBuilder()
        for ((name, value) in element.asJsonObject.entrySet()) {
            if (name.startsWith(JwkNames.EXTENSION_PREFIX)) continue
            if (value.isJsonNull && (name == JwkNames.ALG || name == JwkNames.USAGE || name == JwkNames.KID)) continue
            if (!value.isJsonPrimitive || !value.asJsonPrimitive.isString) invalid()
            when (name) {
${parse}
                else -> invalid()
            }
        }
        return fields.build()
    }
}
`;
}
