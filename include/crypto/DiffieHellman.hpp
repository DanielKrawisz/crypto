// Copyright (c) 2026 Daniel Krawisz
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#pragma once

#include <crypto/group.hpp>

// A Diffie-Hellman group allows two parties to establish a shared secret
// over a public channel, using private values that remain secret.
//
// The group has an element g, called the generator or base. Each party
// independently generates a private scalar x and computes its public key
// as g^x. After exchanging public keys, each party raises the other
// party's public key to its own private key. Both obtain the same
// shared secret:
//
//     A = g^a
//     B = g^b
//     K = B^a = A^b = g^(ab)
//
// The security of the protocol relies on the difficulty of recovering
// the shared secret from the public keys and the public parameters.
//
// G::scalar is the type of private keys, and G::element is the type
// of group elements, including public keys and shared secrets.
//
// G::generate uses a cryptographically secure random source to generate
// a private key suitable for the group.
//
// G::power raises a group element to a scalar exponent.
//
// Implementations must ensure that generated private keys are valid
// for their group and that public keys received from other parties
// are validated before being used to derive a shared secret.

namespace crypto {

    template <typename G>
    concept DiffieHellman =
    requires (random::source &x) {
        // generate a random private scalar
        { G::generate (x) } -> Same<typename G::scalar>;
    } && requires (
        const typename G::element &g,
        const typename G::scalar &x
    ) {
        // generate the public key from the private scalar
        // if g is the generator, or generate the shared secret
        // from the other party's public key if g is the public key..
        { G::exp (g, x) } -> Same<typename G::element>;
    };

    template <Group G>
    struct Diffie_Hellman : G {};

    // standard primes for prime field diffie helman.
    namespace rfc3526 {
        inline constexpr uint1536 modp5 {"0x"
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
            "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF"};

        inline constexpr uint2048 modp14 {"0x"
            "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
            "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
            "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
            "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05"
            "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
            "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
            "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718"
            "3995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff"};

        inline constexpr uint3072 modp15 {"0x"
            "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
            "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
            "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
            "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05"
            "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
            "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
            "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718"
            "3995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33"
            "a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7"
            "abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864"
            "d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e2"
            "08e24fa074e5ab3143db5bfce0fd108e4b82d120a93ad2caffffffffffffffff"};

        inline constexpr uint4096 modp16 {"0x"
            "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
            "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
            "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
            "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05"
            "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
            "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
            "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718"
            "3995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33"
            "a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7"
            "abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864"
            "d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e2"
            "08e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d7"
            "88719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8"
            "dbbbc2db04de8ef92e8efc141fbecaa6287c59474e6bc05d99b2964fa090c3a2"
            "233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa9"
            "93b4ea988d8fddc186ffb7dc90a6c08f4df435c934063199ffffffffffffffff"};

        inline constexpr uint6144 modp17 {"0x"
            "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
            "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
            "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
            "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05"
            "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
            "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
            "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718"
            "3995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33"
            "a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7"
            "abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864"
            "d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e2"
            "08e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d7"
            "88719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8"
            "dbbbc2db04de8ef92e8efc141fbecaa6287c59474e6bc05d99b2964fa090c3a2"
            "233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa9"
            "93b4ea988d8fddc186ffb7dc90a6c08f4df435c93402849236c3fab4d27c7026"
            "c1d4dcb2602646dec9751e763dba37bdf8ff9406ad9e530ee5db382f413001ae"
            "b06a53ed9027d831179727b0865a8918da3edbebcf9b14ed44ce6cbaced4bb1b"
            "db7f1447e6cc254b332051512bd7af426fb8f401378cd2bf5983ca01c64b92ec"
            "f032ea15d1721d03f482d7ce6e74fef6d55e702f46980c82b5a84031900b1c9e"
            "59e7c97fbec7e8f323a97a7e36cc88be0f1d45b7ff585ac54bd407b22b4154aa"
            "cc8f6d7ebf48e1d814cc5ed20f8037e0a79715eef29be32806a1d58bb7c5da76"
            "f550aa3d8a1fbff0eb19ccb1a313d55cda56c9ec2ef29632387fe8d76e3c0468"
            "043e8f663f4860ee12bf2d5b0b7474d6e694f91e6dcc4024ffffffffffffffff"};

        inline constexpr uint8192 modp18 {"0x"
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
            "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
            "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
            "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
            "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
            "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
            "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
            "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7"
            "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8"
            "DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2"
            "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9"
            "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026"
            "C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AE"
            "B06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B"
            "DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92EC"
            "F032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E"
            "59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA"
            "CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76"
            "F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468"
            "043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E4"
            "38777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300741FA7BF8AFC47ED"
            "2576F6936BA424663AAB639C5AE4F5683423B4742BF1C978238F16CBE39D652D"
            "E3FDB8BEFC848AD922222E04A4037C0713EB57A81A23F0C73473FC646CEA306B"
            "4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A062B3CF5B3A278A6"
            "6D2A13F83F44F82DDF310EE074AB6A364597E899A0255DC164F31CC50846851D"
            "F9AB48195DED7EA1B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F92"
            "4009438B481C6CD7889A002ED5EE382BC9190DA6FC026E479558E4475677E9AA"
            "9E3050E2765694DFC81F56E880B96E7160C980DD98EDD3DFFFFFFFFFFFFFFFFF"};
    }

    namespace rfc7919 {
        inline constexpr uint2048 ffdhe2048 {"0x"
            "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695"
            "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a"
            "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935"
            "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a"
            "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4"
            "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61"
            "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005"
            "c58ef1837d1683b2c6f34a26c1b2effa886b423861285c97ffffffffffffffff"};

        inline constexpr uint3072 ffdhe3072 {"0x"
            "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695"
            "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a"
            "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935"
            "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a"
            "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4"
            "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61"
            "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005"
            "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b"
            "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c"
            "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff"
            "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e"
            "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b66c62e37ffffffffffffffff"};

        inline constexpr uint4096 ffdhe4096 {"0x"
            "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695"
            "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a"
            "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935"
            "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a"
            "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4"
            "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61"
            "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005"
            "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b"
            "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c"
            "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff"
            "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e"
            "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb"
            "7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a"
            "7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038"
            "092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf"
            "8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e655f6affffffffffffffff"};

        inline constexpr uint6144 ffdhe6144 {"0x"
            "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695"
            "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a"
            "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935"

            "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a"
            "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4"
            "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61"
            "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005"
            "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b"
            "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c"
            "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff"
            "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e"
            "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb"
            "7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a"
            "7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038"
            "092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf"
            "8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e0dd9020bfd64b645036c7a"
            "4e677d2c38532a3a23ba4442caf53ea63bb454329b7624c8917bdd64b1c0fd4c"
            "b38e8c334c701c3acdad0657fccfec719b1f5c3e4e46041f388147fb4cfdb477"
            "a52471f7a9a96910b855322edb6340d8a00ef092350511e30abec1fff9e3a26e"
            "7fb29f8c183023c3587e38da0077d9b4763e4e4b94b2bbc194c6651e77caf992"
            "eeaac0232a281bf6b3a739c1226116820ae8db5847a67cbef9c9091b462d538c"
            "d72b03746ae77f5e62292c311562a846505dc82db854338ae49f5235c95b9117"
            "8ccf2dd5cacef403ec9d1810c6272b045b3b71f9dc6b80d63fdd4a8e9adb1e69"
            "62a69526d43161c1a41d570d7938dad4a40e329cd0e40e65ffffffffffffffff"};

        inline constexpr uint8192 ffdhe8192 {"0x"
            "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695"
            "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a"
            "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935"
            "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a"
            "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4"
            "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61"
            "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005"
            "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b"
            "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c"
            "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff"
            "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e"
            "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb"
            "7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a"
            "7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038"
            "092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf"
            "8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e0dd9020bfd64b645036c7a"
            "4e677d2c38532a3a23ba4442caf53ea63bb454329b7624c8917bdd64b1c0fd4c"
            "b38e8c334c701c3acdad0657fccfec719b1f5c3e4e46041f388147fb4cfdb477"
            "a52471f7a9a96910b855322edb6340d8a00ef092350511e30abec1fff9e3a26e"
            "7fb29f8c183023c3587e38da0077d9b4763e4e4b94b2bbc194c6651e77caf992"
            "eeaac0232a281bf6b3a739c1226116820ae8db5847a67cbef9c9091b462d538c"
            "d72b03746ae77f5e62292c311562a846505dc82db854338ae49f5235c95b9117"
            "8ccf2dd5cacef403ec9d1810c6272b045b3b71f9dc6b80d63fdd4a8e9adb1e69"
            "62a69526d43161c1a41d570d7938dad4a40e329ccff46aaa36ad004cf600c838"
            "1e425a31d951ae64fdb23fcec9509d43687feb69edd1cc5e0b8cc3bdf64b10ef"
            "86b63142a3ab8829555b2f747c932665cb2c0f1cc01bd70229388839d2af05e4"
            "54504ac78b7582822846c0ba35c35f5c59160cc046fd8251541fc68c9c86b022"
            "bb7099876a460e7451a8a93109703fee1c217e6c3826e52c51aa691e0e423cfc"
            "99e9e31650c1217b624816cdad9a95f9d5b8019488d9c0a0a1fe3075a577e231"
            "83f81d4a3f2fa4571efc8ce0ba8a4fe8b6855dfe72b0a66eded2fbabfbe58a30"
            "fafabe1c5d71a87e2f741ef8c1fe86fea6bbfde530677f0d97d11d49f7a8443d"
            "0822e506a9f4614e011e2a94838ff88cd68c8bb7c5c6424cffffffffffffffff"};
    }

    using Diffie_Hellman_modp5 = Diffie_Hellman<multiplicative_mod_prime<rfc3526::modp5, 2, (rfc3526::modp5 - 1) / 2>>;

    using Diffie_Hellman_modp14 = Diffie_Hellman<multiplicative_mod_prime<rfc3526::modp14, 2, (rfc3526::modp14 - 1) / 2>>;

    using Diffie_Hellman_modp15 = Diffie_Hellman<multiplicative_mod_prime<rfc3526::modp15, 2, (rfc3526::modp15 - 1) / 2>>;

    using Diffie_Hellman_modp16 = Diffie_Hellman<multiplicative_mod_prime<rfc3526::modp16, 2, (rfc3526::modp16 - 1) / 2>>;

    using Diffie_Hellman_modp17 = Diffie_Hellman<multiplicative_mod_prime<rfc3526::modp17, 2, (rfc3526::modp17 - 1) / 2>>;

    using Diffie_Hellman_modp18 = Diffie_Hellman<multiplicative_mod_prime<rfc3526::modp18, 2, (rfc3526::modp18 - 1) / 2>>;

    using Diffie_Hellman_ffdhe2048 = Diffie_Hellman<multiplicative_mod_prime<rfc7919::ffdhe2048, 2, (rfc7919::ffdhe2048 - 1) / 2>>;

    using Diffie_Hellman_ffdhe3072 = Diffie_Hellman<multiplicative_mod_prime<rfc7919::ffdhe3072, 2, (rfc7919::ffdhe3072 - 1) / 2>>;

    using Diffie_Hellman_ffdhe4096 = Diffie_Hellman<multiplicative_mod_prime<rfc7919::ffdhe4096, 2, (rfc7919::ffdhe4096 - 1) / 2>>;

    using Diffie_Hellman_ffdhe6144 = Diffie_Hellman<multiplicative_mod_prime<rfc7919::ffdhe6144, 2, (rfc7919::ffdhe6144 - 1) / 2>>;

    using Diffie_Hellman_ffdhe8192 = Diffie_Hellman<multiplicative_mod_prime<rfc7919::ffdhe8192, 2, (rfc7919::ffdhe8192 - 1) / 2>>;

}
