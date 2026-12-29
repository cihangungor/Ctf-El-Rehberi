public class Main {
  static int[] S = new int[256];
  public static void main(String[] x) {
    for (int i = 0; i < 256; i++) S[i] = (i * 167 + 13) & 255;
    char[] f = "REDACTED".toCharArray();
    int n = (f.length + 3) / 4;
    for (int i = 0; i < n; i++) {
      int w = 0;
      for (int j = 0; j < 4; j++) w |= (i * 4 + j < f.length ? S[f[i * 4 + j]] : 0) << (8 * j);
      w = Integer.rotateLeft(w, 9) ^ 0x1337BEEF; w += w << 3;
      System.out.println(w);
    }
  }
}
