// Copyright (c) 2026 Daniel Krawisz
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once

#include <data/crypto/RSA.hpp>

// NIST SP 800-56B Rev. 2, Recommendation for Pair-Wise Key-Establishment Using Integer Factorization Cryptography
// RFC 8017 specifies RSAES-OAEP as the encryption scheme to support for new applications. It combines RSA with an encoding procedure that incorporates randomness and a hash function.

// this is bare RSA, so not yet practical in a real system.

namespace crypto {
    using namespace data::crypto;
    using namespace data;


}

