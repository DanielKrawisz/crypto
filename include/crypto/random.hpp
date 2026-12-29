// Copyright (c) 2025 Daniel Krawisz
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once

#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>

#include <data/concepts.hpp>
#include <data/random.hpp>
#include <data/array.hpp>
#include <data/slice.hpp>

#include <crypto/NIST_DRBG.hpp>

#include <cryptopp/random.hpp>

namespace crypto::random {
    using namespace data::random;

    template <typename engine> concept DRBG =
        data::random::RNG<engine> &&
        std::derived_from<engine, source> &&
        requires (engine &e, byte_slice b) {
            { e.reseed (b) };
        } && requires {
            engine::MaxStrength;
        };

    // Direct OS entropy (nonblocking)
    using OS_entropy = CryptoPP::crypto_pp_secure_source<CryptoPP::NonblockingRng>;

    // Direct OS entropy (may block)
    using OS_entropy_strong = CryptoPP::crypto_pp_secure_source<CryptoPP::BlockingRng>;

    using default_secure_random = automatic_reseed<NIST::auto_generate_with_additional_entropy<NIST::HMAC_DRBG<hash::SHA2_256>>>;

    // NOTE: we do not actually implement this function.
    source &get (size_type min_strength = 112);

}
