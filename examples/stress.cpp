#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <numeric>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

struct Item { std::string name; int score; };
struct Node { virtual ~Node() = default; virtual int eval(int x) const = 0; };
struct AddNode : Node { int c; explicit AddNode(int v): c(v) {} int eval(int x) const override { return x + c; } };
struct MulNode : Node { int c; explicit MulNode(int v): c(v) {} int eval(int x) const override { return x * c; } };

static int fib(int n) { return n < 2 ? n : fib(n-1) + fib(n-2); }

int main(int argc, char** argv) {
    std::vector<std::string> words;
    for (int i = 0; i < 40; ++i) words.push_back("w" + std::to_string((i * 17) % 97));
    std::sort(words.begin(), words.end());
    words.erase(std::unique(words.begin(), words.end()), words.end());
    std::ostringstream joined;
    for (size_t i = 0; i < words.size(); ++i) { if (i) joined << ','; joined << words[i]; }
    std::string text = joined.str();
    std::unordered_map<std::string, int> counts;
    for (const auto& w : words) counts[w] += (int)w.size();
    std::vector<Item> items;
    for (size_t i = 0; i < words.size(); ++i) items.push_back({words[i], (int)(i * i)});
    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b){ return a.score > b.score; });
    std::function<int(int)> fn = [&](int x){ return x * 2 + 1; };
    std::unique_ptr<Node> node = std::make_unique<MulNode>(3);
    int value = node->eval(fn(fib(12)));
    double dist = std::sqrt(2.0) * std::sin(0.5) + std::cos(0.25);
    char buffer[128];
    std::snprintf(buffer, sizeof(buffer), "%.4f", dist);
    std::printf("stress %zu %zu %d %d %s %s\n", words.size(), text.size(), value, counts["w7"], text.c_str(), buffer);
    return 0;
}
