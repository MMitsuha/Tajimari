#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

#if defined(_MSC_VER)
#define TAJIMARI_NOINLINE __declspec(noinline)
#else
#define TAJIMARI_NOINLINE __attribute__((noinline))
#endif

// Mutual recursion across two functions.
TAJIMARI_NOINLINE int mutual_odd(int n);

TAJIMARI_NOINLINE int mutual_even(int n) {
    if (n == 0) return 1;
    return mutual_odd(n - 1) + 2;
}

TAJIMARI_NOINLINE int mutual_odd(int n) {
    if (n == 0) return 0;
    return mutual_even(n - 1) + 3;
}

// Recursive-descent arithmetic expression evaluator supporting + - * / () and unary -.
struct Parser {
    const char* p;
    bool ok;

    void skip_spaces() {
        while (*p == ' ' || *p == '\t') ++p;
    }

    TAJIMARI_NOINLINE long long parse_expr() {
        long long value = parse_term();
        while (ok) {
            skip_spaces();
            if (*p == '+') {
                ++p;
                value += parse_term();
            } else if (*p == '-') {
                ++p;
                value -= parse_term();
            } else {
                break;
            }
        }
        return value;
    }

    TAJIMARI_NOINLINE long long parse_term() {
        long long value = parse_unary();
        while (ok) {
            skip_spaces();
            if (*p == '*') {
                ++p;
                value *= parse_unary();
            } else if (*p == '/') {
                ++p;
                long long rhs = parse_unary();
                if (rhs == 0) {
                    ok = false;
                    return 0;
                }
                value /= rhs;
            } else {
                break;
            }
        }
        return value;
    }

    TAJIMARI_NOINLINE long long parse_unary() {
        skip_spaces();
        if (*p == '-') {
            ++p;
            return -parse_unary();
        }
        if (*p == '+') {
            ++p;
            return parse_unary();
        }
        return parse_primary();
    }

    TAJIMARI_NOINLINE long long parse_primary() {
        skip_spaces();
        if (*p == '(') {
            ++p;
            long long value = parse_expr();
            skip_spaces();
            if (*p == ')') {
                ++p;
            } else {
                ok = false;
            }
            return value;
        }
        if (*p < '0' || *p > '9') {
            ok = false;
            return 0;
        }
        long long value = 0;
        while (*p >= '0' && *p <= '9') {
            value = value * 10 + (*p - '0');
            ++p;
        }
        return value;
    }
};

struct Record {
    int key;
    int weight;
};

TAJIMARI_NOINLINE int compare_records(const void* lhs, const void* rhs) {
    const auto* a = static_cast<const Record*>(lhs);
    const auto* b = static_cast<const Record*>(rhs);
    if (a->key != b->key) return a->key < b->key ? -1 : 1;
    return (a->weight > b->weight) - (a->weight < b->weight);
}

using UnaryOp = int64_t (*)(int64_t);

TAJIMARI_NOINLINE int64_t op_double(int64_t x) { return x * 2 + 1; }
TAJIMARI_NOINLINE int64_t op_square(int64_t x) { return x * x - 3; }
TAJIMARI_NOINLINE int64_t op_xor_mix(int64_t x) { return (x ^ 0x5A5A) + 17; }
TAJIMARI_NOINLINE int64_t op_shift(int64_t x) { return (x << 3) - (x >> 1); }

static const UnaryOp kConstOps[4] = {op_double, op_square, op_xor_mix, op_shift};

TAJIMARI_NOINLINE uint64_t test_integer_edge_cases() {
    volatile int64_t neg = -1000003LL;
    volatile int64_t div_pos = 17LL;
    volatile int64_t div_neg = -19LL;
    int64_t q1 = neg / div_pos;
    int64_t r1 = neg % div_pos;
    int64_t q2 = neg / div_neg;
    int64_t r2 = neg % div_neg;

    volatile int32_t i32_min = INT32_MIN;
    volatile int32_t i32_div = -7;
    int32_t q3 = i32_min / i32_div;
    int32_t r3 = i32_min % i32_div;

    volatile uint64_t umax = UINT64_MAX;
    volatile uint64_t udiv = 97ULL;
    uint64_t uq = umax / udiv;
    uint64_t ur = umax % udiv;

    // Narrowing/widening signed and unsigned shifts.
    volatile int16_t s16 = -12345;
    volatile uint8_t u8 = 0xD3U;
    int64_t combined = q1 + r1 + q2 + r2 + static_cast<int64_t>(q3) +
                       static_cast<int64_t>(r3) +
                       static_cast<int64_t>(s16 >> 3) +
                       static_cast<int64_t>(static_cast<uint16_t>(u8) << 4);
    return static_cast<uint64_t>(combined) ^ (uq + ur * 31ULL);
}

TAJIMARI_NOINLINE uint64_t test_memory_and_strings() {
    // Exercise memset, memcpy, overlapping forward & backward memmove, memcmp,
    // strlen, strchr, strstr.
    std::array<char, 160> buf{};
    std::memset(buf.data(), 'A', 128);
    buf[128] = '\0';
    const char* tag = "tajimari-mem-probe";
    size_t tag_len = std::strlen(tag);
    std::memcpy(buf.data() + 16, tag, tag_len);
    // Overlapping move forward.
    std::memmove(buf.data() + 24, buf.data() + 16, tag_len);
    // Overlapping move backward.
    std::memmove(buf.data() + 8, buf.data() + 24, tag_len);

    const char* found_str = std::strstr(buf.data(), "mem-probe");
    const char* found_ch = std::strchr(buf.data(), '-');
    volatile size_t cmp_len = tag_len;
    volatile size_t small_len = 3;
    int cmp_eq = std::memcmp(buf.data() + 8, tag, cmp_len);
    int cmp_lt = std::memcmp("abc", "abd", small_len) < 0 ? 1 : 0;

    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < 128; ++i) {
        hash ^= static_cast<uint8_t>(buf[i]);
        hash *= 1099511628211ULL;
    }
    hash ^= static_cast<uint64_t>(found_str != nullptr ? (found_str - buf.data()) : -1);
    hash ^= static_cast<uint64_t>(found_ch != nullptr ? (found_ch - buf.data()) : -1) << 8;
    hash ^= static_cast<uint64_t>(cmp_eq == 0 ? 1 : 0) << 16;
    hash ^= static_cast<uint64_t>(cmp_lt) << 17;
    return hash;
}

TAJIMARI_NOINLINE int test_math_and_variadics(char* summary, size_t summary_cap) {
    volatile double a = -12.75;
    volatile double b = 3.5;
    double fl = std::floor(a);
    double ce = std::ceil(a);
    double tr = std::trunc(a);
    double rd = std::round(b);
    double fm = std::fmod(27.5, 4.0);
    double cp = std::copysign(5.0, a);
    double sq = std::sqrt(225.0);
    double ab = std::fabs(a);
    double fma_v = std::fma(b, 2.0, 0.5);
    int predicates = (static_cast<int>(ab * 4.0) == 51 ? 1 : 0) |
                     (static_cast<int>(fma_v * 2.0) == 15 ? 2 : 0) |
                     (static_cast<int>(cp) == -5 ? 4 : 0) |
                     ((b > a) ? 8 : 0);

    // Variadic snprintf + sscanf with mixed integer, 64-bit, double, string args.
    char line[256] = {};
    int written = std::snprintf(
        line, sizeof(line), "v %d %lld %llu %.2f %.2f %.2f %.2f %.2f %.2f %.2f %s",
        predicates, -9876543210LL, 123456789012ULL, fl, ce, tr, rd, fm, cp, sq,
        "ok");
    int parsed_pred = 0;
    long long parsed_i64 = 0;
    unsigned long long parsed_u64 = 0;
    double p0 = 0, p1 = 0, p2 = 0, p3 = 0, p4 = 0, p5 = 0, p6 = 0;
    char parsed_tag[32] = {};
    int scanned = std::sscanf(
        line, "v %d %lld %llu %lf %lf %lf %lf %lf %lf %lf %31s",
        &parsed_pred, &parsed_i64, &parsed_u64, &p0, &p1, &p2, &p3, &p4, &p5,
        &p6, parsed_tag);
    double sum = p0 + p1 + p2 + p3 + p4 + p5 + p6;
    std::snprintf(summary, summary_cap, "%d:%d:%d:%lld:%llu:%.2f:%s", written,
                  scanned, parsed_pred, parsed_i64, parsed_u64, sum, parsed_tag);
    return scanned;
}

TAJIMARI_NOINLINE bool test_file_roundtrip(const char* path, std::string& out) {
    FILE* wf = std::fopen(path, "wb");
    if (wf == nullptr) return false;
    const char payload[] = "line1:tajimari\nline2:binary\x00\x01\x02\x7f\xff:end";
    const size_t payload_size = sizeof(payload) - 1;
    if (std::fwrite(payload, 1, payload_size, wf) != payload_size) {
        std::fclose(wf);
        return false;
    }
    if (std::fclose(wf) != 0) return false;

    FILE* rf = std::fopen(path, "rb");
    if (rf == nullptr) return false;
    if (std::fseek(rf, 0, SEEK_END) != 0) {
        std::fclose(rf);
        return false;
    }
    long size = std::ftell(rf);
    if (size != static_cast<long>(payload_size)) {
        std::fclose(rf);
        return false;
    }
    if (std::fseek(rf, 6, SEEK_SET) != 0) {
        std::fclose(rf);
        return false;
    }
    char slice[9] = {};
    if (std::fread(slice, 1, 8, rf) != 8) {
        std::fclose(rf);
        return false;
    }
    if (std::fseek(rf, 0, SEEK_SET) != 0) {
        std::fclose(rf);
        return false;
    }
    std::vector<uint8_t> read_back(static_cast<size_t>(size), 0);
    if (std::fread(read_back.data(), 1, read_back.size(), rf) != read_back.size()) {
        std::fclose(rf);
        return false;
    }
    std::fclose(rf);
    bool exact = std::memcmp(read_back.data(), payload, payload_size) == 0;
    char summary[64] = {};
    std::snprintf(summary, sizeof(summary), "%ld:%s:%d", size, slice,
                  exact ? 1 : 0);
    out = summary;
    return exact;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: runtime_io <io-file> [extra-args...]\n");
        return 2;
    }

    const char* env_val = std::getenv("TAJIMARI_E2E_ENV");
    std::printf("env=%s\n", env_val != nullptr ? env_val : "(unset)");

    std::string io_summary;
    if (!test_file_roundtrip(argv[1], io_summary)) {
        std::fprintf(stderr, "runtime_io: file roundtrip failed\n");
        return 3;
    }
    std::printf("io=%s\n", io_summary.c_str());

    // Mutual recursion (depth 64).
    int mut_even = mutual_even(64);
    int mut_odd = mutual_odd(63);

    // Expression parser.
    Parser parser{"(12 + 34) * -(5 - 9) + 100 / (2 + 3) - 7 * (6 - 2)", true};
    long long expr_val = parser.parse_expr();

    // qsort + bsearch + const & mutable function pointer tables.
    Record records[6] = {{40, 2}, {10, 5}, {30, 1}, {20, 4}, {50, 3}, {20, 2}};
    std::qsort(records, 6, sizeof(Record), compare_records);
    Record key{20, 4};
    const auto* found = static_cast<const Record*>(
        std::bsearch(&key, records, 6, sizeof(Record), compare_records));
    int found_index = found != nullptr ? static_cast<int>(found - records) : -1;

    UnaryOp mutable_ops[4] = {op_shift, op_xor_mix, op_square, op_double};
    int64_t dispatch_acc = 5;
    for (int i = 0; i < 8; ++i) {
        dispatch_acc = kConstOps[i & 3](dispatch_acc & 0xFF);
        dispatch_acc ^= mutable_ops[i & 3]((dispatch_acc & 0x3F) + i);
    }

    uint64_t int_edge = test_integer_edge_cases();
    uint64_t mem_hash = test_memory_and_strings();
    char math_summary[128] = {};
    test_math_and_variadics(math_summary, sizeof(math_summary));

    std::printf("rec=%d:%d expr=%lld:%d bsearch=%d dispatch=%lld\n",
                mut_even, mut_odd, expr_val, parser.ok ? 1 : 0, found_index,
                static_cast<long long>(dispatch_acc));
    std::printf("edge=%llu mem=%llu math=%s\n",
                static_cast<unsigned long long>(int_edge),
                static_cast<unsigned long long>(mem_hash), math_summary);

    // Echo extra argv entries to verify empty/space/special/many-arg handling.
    std::printf("extra_argc=%d", argc - 2);
    for (int i = 2; i < argc; ++i) {
        std::printf(" [%d]=<%s>", i - 2, argv[i]);
    }
    std::printf("\n");

    // Emit a deterministic stderr line alongside stdout.
    std::fprintf(stderr, "runtime_io_stderr:ok:%d\n", argc - 2);
    return 0;
}
