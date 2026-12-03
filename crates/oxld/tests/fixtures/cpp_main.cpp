#include <iostream>
#include <vector>
#include <string>
#include <map>
#include <stdexcept>
#include <memory>
std::string join(const std::vector<std::string>& v);
struct Base { virtual ~Base() = default; virtual int f() const { return 1; } };
struct Derived : Base { int f() const override { return 2; } };
static struct Init { Init() { std::cout << "static init\n"; } } g_init;
int main() {
    std::vector<std::string> v{"a", "b", "c"};
    std::map<std::string, int> m{{"x", 1}, {"y", 2}};
    std::unique_ptr<Base> p = std::make_unique<Derived>();
    try { throw std::runtime_error("boom"); }
    catch (const std::exception& e) { std::cout << "caught " << e.what() << "\n"; }
    std::cout << join(v) << " " << m["y"] << " " << p->f() << std::endl;
    return 0;
}
