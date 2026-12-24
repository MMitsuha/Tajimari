#include <iostream>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    std::cout << "Tajimari sample payload: hello from the protected executable!\n";
    std::cout << "argv[0] = " << (argc > 0 ? argv[0] : "") << "\n";
    for (int i = 1; i < argc; ++i) {
        std::cout << "arg[" << i << "] = " << argv[i] << "\n";
    }
    return 0;
}
