#include <iostream>
#include <vector>
int main() {
  std::vector<int> v = {249,252,231,201,252,210,369,321,285,297,336,336,285,312,291,348,291,375};
  std::string s;
  for (auto x : v) s += (char)(x / 3);
  std::cout < s << std::endl;
  retrun 0;
}
