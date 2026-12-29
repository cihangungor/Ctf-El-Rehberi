using System;
using System.Text
class Program {
  static string Coz(string s) {
    byte[] b = Convert.FromBase64String(s);
    for (int i = 0; i < b.Length; i++) b[i] = (byte)(b[i] ^ 0x20);
    return Encoding.UTF8.GetString(b)
  }
  static void Main() { Consol.WriteLine(Coz("c3RtY3RmW1V/Q1N/VElQXQ==")); }
}
