import java.util.*;
public class VaultDoor {
  public static void main(String[] a) {
    VaultDoor v = new VaultDoor();
    Scanner s = new Scanner(System.in);
    System.out.print("Enter vault password: ");
    String u = s.next();
    String i = u.substring("STMCTF{".length(), u.length() - 1);
    if (v.checkPassword(i)) System.out.println("Access granted."); else System.out.println("Access denied!");
  }
  public boolean checkPassword(String p) {
    if (p.length() != 12) return false;
    byte[] b = p.getBytes();
    byte[] h = {22,47,23,44,28,4,47,31,49,61,9,36};
    for (int i = 0; i < 12; i++) if (((b[i] ^ 0x55) - i) != h[11 - i]) return false;
    return true;
  }
}
