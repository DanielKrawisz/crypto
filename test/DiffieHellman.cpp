// Copyright (c) 2026 Daniel Krawisz
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <gtest/gtest.h>
#include <crypto/DiffieHellman.hpp>

namespace crypto {

    using Diffie_Hellman_Types = ::testing::Types<
        Diffie_Hellman_modp5,
        Diffie_Hellman_modp14,
        Diffie_Hellman_modp15,
        Diffie_Hellman_modp16,
        Diffie_Hellman_modp17,
        Diffie_Hellman_modp18,
        Diffie_Hellman_ffdhe2048,
        Diffie_Hellman_ffdhe3072,
        Diffie_Hellman_ffdhe4096,
        Diffie_Hellman_ffdhe6144,
        Diffie_Hellman_ffdhe8192>;

    template <typename DH>
    struct Diffie_Hellman_Test : ::testing::Test {
        using diffie_hellman = DH;
    };

    TYPED_TEST_SUITE (Diffie_Hellman_Test, Diffie_Hellman_Types);

    data::random::std_random<std::default_random_engine> r_DH {506};

    TYPED_TEST (Diffie_Hellman_Test, SharedSecret) {
        using DH = typename TestFixture::diffie_hellman;
        using element = typename DH::element;
        using scalar = typename DH::scalar;

        scalar alice_private;
        scalar bob_private;

        DH::random (r_DH, alice_private);
        DH::random (r_DH, bob_private);

        const element alice_public = DH::generate (alice_private);
        const element bob_public = DH::generate (bob_private);

        const element alice_shared = DH::exp (bob_public, alice_private);
        const element bob_shared = DH::exp (alice_public, bob_private);

        EXPECT_EQ (alice_shared, bob_shared);
    }

}
