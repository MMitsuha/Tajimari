// Compact Ed25519 implementation derived from the public-domain TweetNaCl
// reference (Bernstein, van Gastel, Janssen, Jansen, Schwenk, Wilcox-O'Hearn).
// Used by the licensing runtime to verify public-key signed serial numbers.
#include "tajimari/ed25519.hpp"

#include <algorithm>
#include <cstring>
#include <vector>

namespace tajimari::ed25519 {

namespace {

using i64 = int64_t;
using u8 = uint8_t;
using gf = std::array<i64, 16>;

// ---------------------------------------------------------------------------
// SHA-512
// ---------------------------------------------------------------------------
struct Sha512 {
    uint64_t h[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
                     0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                     0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                     0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
    uint8_t buffer[128]{};
    size_t buffer_length = 0;
    uint64_t total_low = 0;
    uint64_t total_high = 0;

    static uint64_t rotr(uint64_t value, unsigned shift) {
        return (value >> shift) | (value << (64U - shift));
    }

    void compress(const uint8_t* block) {
        static constexpr uint64_t k[80] = {
            0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL,
            0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
            0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
            0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
            0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
            0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
            0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL,
            0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
            0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
            0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
            0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL,
            0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
            0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL,
            0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
            0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
            0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
            0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL,
            0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
            0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL,
            0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
            0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
            0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
            0xd192e819d6ef5218ULL, 0xd69906245565a910ULL,
            0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
            0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
            0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
            0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
            0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
            0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL,
            0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
            0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL,
            0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
            0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
            0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
            0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
            0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
            0x28db77f523047d84ULL, 0x32caab7b40c72493ULL,
            0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
            0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
            0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};

        uint64_t w[80];
        for (int i = 0; i < 16; ++i) {
            uint64_t value = 0;
            for (int b = 0; b < 8; ++b) {
                value = (value << 8) | block[i * 8 + b];
            }
            w[i] = value;
        }
        for (int i = 16; i < 80; ++i) {
            uint64_t s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^
                          (w[i - 15] >> 7);
            uint64_t s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^
                          (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint64_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 80; ++i) {
            uint64_t s1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
            uint64_t ch = (e & f) ^ ((~e) & g);
            uint64_t temp1 = hh + s1 + ch + k[i] + w[i];
            uint64_t s0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
            uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint64_t temp2 = s0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }

    void update(const uint8_t* data, size_t length) {
        uint64_t old_low = total_low;
        total_low += length;
        if (total_low < old_low) {
            ++total_high;
        }
        while (length > 0) {
            size_t space = sizeof(buffer) - buffer_length;
            size_t chunk = length < space ? length : space;
            std::memcpy(buffer + buffer_length, data, chunk);
            buffer_length += chunk;
            data += chunk;
            length -= chunk;
            if (buffer_length == sizeof(buffer)) {
                compress(buffer);
                buffer_length = 0;
            }
        }
    }

    void finish(uint8_t out[64]) {
        uint64_t bits_low = total_low << 3;
        uint64_t bits_high = (total_high << 3) | (total_low >> 61);
        buffer[buffer_length++] = 0x80;
        if (buffer_length > 112) {
            while (buffer_length < 128) buffer[buffer_length++] = 0;
            compress(buffer);
            buffer_length = 0;
        }
        while (buffer_length < 112) buffer[buffer_length++] = 0;
        for (int i = 7; i >= 0; --i) {
            buffer[buffer_length++] =
                static_cast<uint8_t>((bits_high >> (i * 8)) & 0xFF);
        }
        for (int i = 7; i >= 0; --i) {
            buffer[buffer_length++] =
                static_cast<uint8_t>((bits_low >> (i * 8)) & 0xFF);
        }
        compress(buffer);
        for (int i = 0; i < 8; ++i) {
            for (int b = 0; b < 8; ++b) {
                out[i * 8 + b] =
                    static_cast<uint8_t>((h[i] >> ((7 - b) * 8)) & 0xFF);
            }
        }
    }
};

void sha512(const uint8_t* data, size_t length, uint8_t out[64]) {
    Sha512 hash;
    hash.update(data, length);
    hash.finish(out);
}

// ---------------------------------------------------------------------------
// GF(2^255 - 19)
// ---------------------------------------------------------------------------
const gf kZero = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
const gf kOne = {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
const gf kD = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
               0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};
const gf kD2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};
const gf kX = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
               0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};
const gf kY = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
               0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};
const gf kI = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
               0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

void set25519(gf& destination, const gf& source) { destination = source; }

void car25519(gf& o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        i64 c = o[i] >> 16;
        o[(i + 1) * (i < 15 ? 1 : 0)] +=
            c - 1 + 37 * (c - 1) * (i == 15 ? 1 : 0);
        o[i] -= c << 16;
    }
}

void sel25519(gf& p, gf& q, int b) {
    i64 c = ~static_cast<i64>(b - 1);
    for (int i = 0; i < 16; ++i) {
        i64 t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

void pack25519(u8* out, const gf& n) {
    gf t = n;
    gf m{};
    for (int i = 0; i < 16; ++i) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        out[2 * i] = static_cast<u8>(t[i] & 0xff);
        out[2 * i + 1] = static_cast<u8>(t[i] >> 8);
    }
}

bool neq25519(const gf& a, const gf& b) {
    u8 c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    u8 diff = 0;
    for (int i = 0; i < 32; ++i) diff |= static_cast<u8>(c[i] ^ d[i]);
    return diff != 0;
}

u8 par25519(const gf& a) {
    u8 d[32];
    pack25519(d, a);
    return static_cast<u8>(d[0] & 1);
}

void unpack25519(gf& o, const u8* n) {
    for (int i = 0; i < 16; ++i) {
        o[i] = n[2 * i] + (static_cast<i64>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
}

void gf_add(gf& o, const gf& a, const gf& b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

void gf_sub(gf& o, const gf& a, const gf& b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

void gf_mul(gf& o, const gf& a, const gf& b) {
    i64 t[31] = {0};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    car25519(o);
    car25519(o);
}

void gf_square(gf& o, const gf& a) { gf_mul(o, a, a); }

void inv25519(gf& o, const gf& input) {
    gf c = input;
    for (int a = 253; a >= 0; --a) {
        gf_square(c, c);
        if (a != 2 && a != 4) gf_mul(c, c, input);
    }
    o = c;
}

void pow2523(gf& o, const gf& input) {
    gf c = input;
    for (int a = 250; a >= 0; --a) {
        gf_square(c, c);
        if (a != 1) gf_mul(c, c, input);
    }
    o = c;
}

void point_add(gf p[4], const gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    gf_sub(a, p[1], p[0]);
    gf_sub(t, q[1], q[0]);
    gf_mul(a, a, t);
    gf_add(b, p[0], p[1]);
    gf_add(t, q[0], q[1]);
    gf_mul(b, b, t);
    gf_mul(c, p[3], q[3]);
    gf_mul(c, c, kD2);
    gf_mul(d, p[2], q[2]);
    gf_add(d, d, d);
    gf_sub(e, b, a);
    gf_sub(f, d, c);
    gf_add(g, d, c);
    gf_add(h, b, a);
    gf_mul(p[0], e, f);
    gf_mul(p[1], h, g);
    gf_mul(p[2], g, f);
    gf_mul(p[3], e, h);
}

void point_cswap(gf p[4], gf q[4], u8 b) {
    for (int i = 0; i < 4; ++i) sel25519(p[i], q[i], b);
}

void point_pack(u8* out, gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    gf_mul(tx, p[0], zi);
    gf_mul(ty, p[1], zi);
    pack25519(out, ty);
    out[31] ^= static_cast<u8>(par25519(tx) << 7);
}

void point_scalarmult(gf p[4], gf q[4], const u8* s) {
    set25519(p[0], kZero);
    set25519(p[1], kOne);
    set25519(p[2], kOne);
    set25519(p[3], kZero);
    for (int i = 255; i >= 0; --i) {
        u8 b = static_cast<u8>((s[i / 8] >> (i & 7)) & 1);
        point_cswap(p, q, b);
        point_add(q, p);
        point_add(p, p);
        point_cswap(p, q, b);
    }
}

void point_scalarbase(gf p[4], const u8* s) {
    gf q[4];
    set25519(q[0], kX);
    set25519(q[1], kY);
    set25519(q[2], kOne);
    gf_mul(q[3], kX, kY);
    point_scalarmult(p, q, s);
}

int point_unpackneg(gf r[4], const u8* p) {
    gf t, chk, num, den, den2, den4, den6;
    set25519(r[2], kOne);
    unpack25519(r[1], p);
    gf_square(num, r[1]);
    gf_mul(den, num, kD);
    gf_sub(num, num, r[2]);
    gf_add(den, r[2], den);
    gf_square(den2, den);
    gf_square(den4, den2);
    gf_mul(den6, den4, den2);
    gf_mul(t, den6, num);
    gf_mul(t, t, den);
    pow2523(t, t);
    gf_mul(t, t, num);
    gf_mul(t, t, den);
    gf_mul(t, t, den);
    gf_mul(r[0], t, den);
    gf_square(chk, r[0]);
    gf_mul(chk, chk, den);
    if (neq25519(chk, num)) gf_mul(r[0], r[0], kI);
    gf_square(chk, r[0]);
    gf_mul(chk, chk, den);
    if (neq25519(chk, num)) return -1;
    if (par25519(r[0]) == static_cast<u8>(p[31] >> 7)) {
        gf_sub(r[0], kZero, r[0]);
    }
    gf_mul(r[3], r[0], r[1]);
    return 0;
}

const i64 kL[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};

void mod_l(u8* r, i64 x[64]) {
    for (int i = 63; i >= 32; --i) {
        i64 carry = 0;
        int j = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * kL[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[j] += carry;
        x[i] = 0;
    }
    i64 carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * kL[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) x[j] -= carry * kL[j];
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = static_cast<u8>(x[i] & 255);
    }
}

void reduce_scalar(u8* r) {
    i64 x[64];
    for (int i = 0; i < 64; ++i) x[i] = static_cast<uint64_t>(r[i]);
    std::memset(r, 0, 64);
    mod_l(r, x);
}

void hash_to_scalar(const u8* data, size_t length, u8 out[32]) {
    u8 hash[64];
    sha512(data, length, hash);
    reduce_scalar(hash);
    std::memcpy(out, hash, 32);
}

void clamp_scalar(u8 scalar[32]) {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

}  // namespace

PublicKey public_key_from_seed(const Seed& seed) {
    u8 hash[64];
    sha512(seed.data(), seed.size(), hash);
    u8 scalar[32];
    std::memcpy(scalar, hash, 32);
    clamp_scalar(scalar);
    gf p[4];
    point_scalarbase(p, scalar);
    PublicKey public_key{};
    point_pack(public_key.data(), p);
    return public_key;
}

Signature sign(std::span<const uint8_t> message, const Seed& seed,
               const PublicKey& public_key) {
    u8 hash[64];
    sha512(seed.data(), seed.size(), hash);
    u8 scalar[32];
    std::memcpy(scalar, hash, 32);
    clamp_scalar(scalar);
    const u8* prefix = hash + 32;

    std::vector<u8> buffer(32 + message.size());
    std::memcpy(buffer.data(), prefix, 32);
    if (!message.empty()) {
        std::copy(message.begin(), message.end(), buffer.begin() + 32);
    }
    u8 nonce[32];
    hash_to_scalar(buffer.data(), buffer.size(), nonce);

    gf p[4];
    point_scalarbase(p, nonce);
    Signature signature{};
    point_pack(signature.data(), p);

    std::vector<u8> challenge_input(64 + message.size());
    std::memcpy(challenge_input.data(), signature.data(), 32);
    std::memcpy(challenge_input.data() + 32, public_key.data(), 32);
    if (!message.empty()) {
        std::memcpy(challenge_input.data() + 64, message.data(),
                    message.size());
    }
    u8 challenge[32];
    hash_to_scalar(challenge_input.data(), challenge_input.size(), challenge);

    i64 x[64] = {0};
    for (int i = 0; i < 32; ++i) x[i] = nonce[i];
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 32; ++j) {
            x[i + j] += static_cast<i64>(challenge[i]) *
                        static_cast<i64>(scalar[j]);
        }
    }
    mod_l(signature.data() + 32, x);
    return signature;
}

bool verify(std::span<const uint8_t> message, const Signature& signature,
            const PublicKey& public_key) {
    gf q[4];
    if (point_unpackneg(q, public_key.data()) != 0) {
        return false;
    }
    std::vector<u8> challenge_input(64 + message.size());
    std::memcpy(challenge_input.data(), signature.data(), 32);
    std::memcpy(challenge_input.data() + 32, public_key.data(), 32);
    if (!message.empty()) {
        std::memcpy(challenge_input.data() + 64, message.data(),
                    message.size());
    }
    u8 challenge[32];
    hash_to_scalar(challenge_input.data(), challenge_input.size(), challenge);

    gf p[4];
    point_scalarmult(p, q, challenge);
    gf q2[4];
    point_scalarbase(q2, signature.data() + 32);
    point_add(p, q2);
    u8 packed[32];
    point_pack(packed, p);
    u8 diff = 0;
    for (int i = 0; i < 32; ++i) diff |= static_cast<u8>(packed[i] ^ signature[i]);
    return diff == 0;
}

}  // namespace tajimari::ed25519
