// Copyright (c) 2021 Daniel Krawisz
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once

#include <crypto/random.hpp>

namespace crypto {
    
    struct secret_share {

        // we shouldn't really need this.
        byte Index;

        bytes Data;
    };
    
    cross<secret_share> secret_share_split (random::source &rng, const bytes &message, byte max, byte threshold);
    
    bytes secret_share_merge (cross<secret_share>, byte threshold);
    
}
