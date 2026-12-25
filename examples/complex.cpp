#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <numeric>
#include <sstream>
#include <string>
#include <vector>

struct Base { virtual ~Base() = default; virtual int value() const { return 1; } };
struct Derived : Base { int x; explicit Derived(int v): x(v) {} int value() const override { return x * 3; } };

static int sum_vector(const std::vector<int>& v) {
    int total = 0;
    for (int x : v) total += x;
    return total;
}

int main(int argc, char** argv) {
    std::vector<int> values;
    for (int i = 1; i <= 50; ++i) values.push_back((i * 37) % 101);
    std::sort(values.begin(), values.end());
    std::map<std::string, int> table;
    for (int i = 0; i < 10; ++i) table["key" + std::to_string(i)] = i * i;
    int total = sum_vector(values) + table["key7"];
    std::string text = "hello-" + std::to_string(total);
    std::ostringstream out;
    out << text << ":" << values.front() << ":" << values.back();
    std::unique_ptr<Base> object = std::make_unique<Derived>(argc + 5);
    total += object->value();
    long long product = 1;
    for (int v : values) if (v % 2) product = (product * v) % 1000003;
    std::printf("result %d %lld %zu %s\n", total, product, text.size(), out.str().c_str());
    return 0;
}
