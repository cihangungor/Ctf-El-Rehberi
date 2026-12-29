using System;
class P {
  static void Main() {
    Console.Write("Flag: ");
    string s = Console.ReadLine();
    ulong h = 0x1234;
    for (int i = 0; i + 1 < s.Length + s.Length % 2; i += 2) {
      int a = s[i], b = i + 1 < s.Length ? s[i + 1] : 0;
      int w = a * 256 + b;
      h = (h ^ (ulong)w) * 0x100000001B3UL;
      Console.Write(h + ",");
    }
  }
}
