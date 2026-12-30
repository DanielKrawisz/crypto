// Copyright (c) 2026 Daniel Krawisz
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once

#include <crypto/hash.hpp>
#include <crypto/cipher.hpp>
#include <crypto/MAC/HMAC.hpp>
#include <data/tools/lazy_writer.hpp>

namespace crypto {

    using data::reader;
    using data::writer;

    template <hash::Engine H>
    struct HKDF : reader<byte> {
        using PRK = cipher::symmetric_key<H::DigestSize>;

        // Extract pseudorandom key material from input keying material.
        template <size_type key_size>
        static PRK extract (byte_slice ikm, const cipher::symmetric_key<key_size> &salt) {
            return HMAC<H> (salt, ikm);
        }

        static const cipher::symmetric_key<H::DigestSize> &default_salt () {
            static cipher::symmetric_key<H::DigestSize> DefaultSalt {};
            return DefaultSalt;
        };

        // use default salt.
        static PRK extract (byte_slice ikm) {
            return extract<H::DigestSize> (ikm, default_salt ());
        }

        static bytestring<byte> expand (PRK prk, byte_slice info, size_type length);

        template <size_type key_size>
        HKDF (byte_slice ikm,
              const cipher::symmetric_key<key_size> &salt,
              byte_slice info,
              size_type length): HKDF {extract (ikm, salt), info, length} {}

        HKDF (byte_slice ikm,
              byte_slice info,
              size_type length): HKDF {extract (ikm), info, length} {}

        HKDF (PRK prk, byte_slice info, size_type length):
            Result {expand (prk, info, length)},
            It {Result.begin (), Result.end ()} {}

        bytestring<byte> Result;
        data::iterator_reader<bytestring<byte>::iterator> It;

        void read (byte *b, size_type size) final override {
            It.read (b, size);
        }

        void skip (size_type size) final override {
            It.skip (size);
        }

        // not copyable
        HKDF (const HKDF &) = delete;
        HKDF &operator = (const HKDF &) = delete;
        HKDF (HKDF &&) = delete;
        HKDF &operator = (HKDF &&) = delete;

    };

    template <hash::Engine H>
    bytestring<byte> HKDF<H>::expand (
        PRK prk,
        byte_slice info,
        size_type length
    ) {
        if (length > 255 * H::DigestSize)
            throw std::invalid_argument ("HKDF output too large");

        bytestring<byte> result; {
            data::lazy_bytes_writer writer {result};

            std::vector<byte> previous;
            size_type written = 0;

            for (byte counter = 1; written < length; ++counter) {
                bytestring<byte> input;
                {
                    data::lazy_bytes_writer input_writer {input};
                    input_writer.write (previous.data (), previous.size ());
                    input_writer << info << counter;
                }

                auto dig = HMAC<H> (prk, input);
                previous.resize (H::DigestSize);
                std::copy (dig.begin (), dig.end (), previous.begin ());

                size_type n = std::min (
                    H::DigestSize,
                    length - written);

                writer << byte_slice {
                    previous.data (),
                    n
                };

                written += n;
            }
        }

        return result;
    }

}

