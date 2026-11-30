// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

macro_rules! with_parameter_set {
    ($algorithm:expr, $operation:ident $(, $argument:expr)* $(,)?) => {
        match $algorithm {
            crypto_core::Algorithm::SlhDsaSha2_128s => $operation::<slh_dsa::Sha2_128s>($($argument),*),
            crypto_core::Algorithm::SlhDsaSha2_128f => $operation::<slh_dsa::Sha2_128f>($($argument),*),
            crypto_core::Algorithm::SlhDsaSha2_192s => $operation::<slh_dsa::Sha2_192s>($($argument),*),
            crypto_core::Algorithm::SlhDsaSha2_192f => $operation::<slh_dsa::Sha2_192f>($($argument),*),
            crypto_core::Algorithm::SlhDsaSha2_256s => $operation::<slh_dsa::Sha2_256s>($($argument),*),
            crypto_core::Algorithm::SlhDsaSha2_256f => $operation::<slh_dsa::Sha2_256f>($($argument),*),
            crypto_core::Algorithm::SlhDsaShake128s => $operation::<slh_dsa::Shake128s>($($argument),*),
            crypto_core::Algorithm::SlhDsaShake128f => $operation::<slh_dsa::Shake128f>($($argument),*),
            crypto_core::Algorithm::SlhDsaShake192s => $operation::<slh_dsa::Shake192s>($($argument),*),
            crypto_core::Algorithm::SlhDsaShake192f => $operation::<slh_dsa::Shake192f>($($argument),*),
            crypto_core::Algorithm::SlhDsaShake256s => $operation::<slh_dsa::Shake256s>($($argument),*),
            crypto_core::Algorithm::SlhDsaShake256f => $operation::<slh_dsa::Shake256f>($($argument),*),
            _ => Err(crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
        }
    };
}

pub(super) use with_parameter_set;
