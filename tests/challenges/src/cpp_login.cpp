// Challenge 7: a minimal C++ iostream crackme (MinGW g++, dynamic libstdc++).
// Exercises the emulator's core C++ support: std::getline from std::cin and std::cout output,
// with the libstdc++ stream globals linked as DLL data imports (built dynamic, not -static),
// matching the real-world crackmes. The >>int / manipulator paths are covered by the
// id_password / B64crk end-to-end checks.
//
//   std::getline(std::cin, pass)   must equal "reverse-engineer"
//
// Prints "ACCESS GRANTED" on success, "ACCESS DENIED" otherwise.
#include <iostream>
#include <string>

__attribute__((noinline)) bool check(const std::string& p) { return p == "reverse-engineer"; }

int main() {
    std::string pass;
    std::cout << "password: ";
    std::getline(std::cin, pass);
    std::cout << (check(pass) ? "ACCESS GRANTED\n" : "ACCESS DENIED\n");
    return 0;
}
