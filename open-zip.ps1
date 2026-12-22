# Opens a password-protected NDCTools zip on a PC without 7-Zip or WinRAR.
# (7-Zip and WinRAR open these zips directly; this script is not needed then.)
#   powershell -ExecutionPolicy Bypass -File open-zip.ps1 NDCTools-....zip
# Asks for the password and writes the ordinary zip that is inside, next to it.
param([Parameter(Mandatory = $true)][string]$Zip, [string]$OutDir, [string]$Password)
$ErrorActionPreference = 'Stop'
$Zip = (Resolve-Path $Zip).Path
if (-not $OutDir) { $OutDir = Split-Path -Parent $Zip }
$OutDir = (Resolve-Path $OutDir).Path
if (-not $Password) {
    $s = Read-Host 'Password' -AsSecureString
    $Password = (New-Object Net.NetworkCredential('', $s)).Password
}
# The WinZip AES-256 format: salt(16) check(2) data mac(10), PBKDF2-SHA1, AES-CTR, HMAC-SHA1.
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Text; using System.Security.Cryptography;
public static class NdcZip {
    static void Fill(Stream s, byte[] b, int n) {
        int at = 0;
        while (at < n) { int r = s.Read(b, at, n - at); if (r <= 0) throw new Exception("The zip is cut short. Download it again."); at += r; }
    }
    public static string Open(string zip, string dir, string password) {
        using (FileStream f = File.OpenRead(zip)) {
            byte[] h = new byte[30]; Fill(f, h, 30);
            if (BitConverter.ToUInt32(h, 0) != 0x04034b50 || BitConverter.ToUInt16(h, 8) != 99) throw new Exception("This is not a password-protected NDCTools zip.");
            long size = BitConverter.ToUInt32(h, 18);
            byte[] name = new byte[BitConverter.ToUInt16(h, 26)]; Fill(f, name, name.Length);
            byte[] extra = new byte[BitConverter.ToUInt16(h, 28)]; Fill(f, extra, extra.Length);
            bool ok = false;
            for (int i = 0; i + 4 <= extra.Length; i += 4 + BitConverter.ToUInt16(extra, i + 2))
                if (BitConverter.ToUInt16(extra, i) == 0x9901) ok = extra[i + 8] == 3 && BitConverter.ToUInt16(extra, i + 9) == 0;
            if (!ok || size < 28 || size == 0xFFFFFFFFL) throw new Exception("This zip uses a format this script cannot open.");
            byte[] salt = new byte[16], check = new byte[2]; Fill(f, salt, 16); Fill(f, check, 2);
            byte[] key, mac;
            using (Rfc2898DeriveBytes k = new Rfc2898DeriveBytes(Encoding.UTF8.GetBytes(password), salt, 1000)) {
                key = k.GetBytes(32); mac = k.GetBytes(32);
                byte[] c = k.GetBytes(2);
                if (c[0] != check[0] || c[1] != check[1]) throw new Exception("Wrong password.");
            }
            string target = Path.Combine(dir, Path.GetFileName(Encoding.UTF8.GetString(name)));
            if (File.Exists(target)) throw new Exception("Already there: " + target);
            string part = target + ".part";
            bool good;
            using (HMACSHA1 hmac = new HMACSHA1(mac))
            using (Aes aes = Aes.Create()) {
                aes.Mode = CipherMode.ECB; aes.Padding = PaddingMode.None; aes.Key = key;
                using (ICryptoTransform enc = aes.CreateEncryptor())
                using (FileStream o = File.Create(part)) {
                    byte[] buf = new byte[1 << 20], ctr = new byte[1 << 20], pad = new byte[1 << 20];
                    ulong block = 0; long left = size - 28;
                    while (left > 0) {
                        int n = (int)Math.Min(left, buf.Length); Fill(f, buf, n);
                        hmac.TransformBlock(buf, 0, n, null, 0);
                        int len = (n + 15) / 16 * 16;
                        for (int i = 0; i < len; i += 16) { block++; for (int j = 0; j < 8; j++) ctr[i + j] = (byte)(block >> (8 * j)); }
                        enc.TransformBlock(ctr, 0, len, pad, 0);
                        for (int i = 0; i < n; i++) buf[i] ^= pad[i];
                        o.Write(buf, 0, n); left -= n;
                    }
                }
                hmac.TransformFinalBlock(new byte[0], 0, 0);
                byte[] want = new byte[10]; Fill(f, want, 10);
                good = true; for (int i = 0; i < 10; i++) good &= want[i] == hmac.Hash[i];
            }
            if (!good) { File.Delete(part); throw new Exception("The zip is damaged. Download it again."); }
            File.Move(part, target);
            return target;
        }
    }
}
'@
try { "Done: " + [NdcZip]::Open($Zip, $OutDir, $Password) }
catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; Write-Host $e.Message -ForegroundColor Red; exit 1 }
