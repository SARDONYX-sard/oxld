#include <vector>
#include <string>
std::string join(const std::vector<std::string>& v) { std::string r; for (auto& s : v) r += s; return r; }
