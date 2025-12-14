# TrueSecrets - Memory Forensics Challenge

## Challenge Description
APT group investigation - we have a memory dump from the threat actor's machine. Need to find their custom C2 server source code.

## Initial Analysis

Started with basic memory dump reconnaissance:
```bash
vol3 -f TrueSecrets.raw windows.info
```

Windows 7 SP1 x86 system, captured December 2022.

## Process Investigation

Checked running processes to find anything suspicious:
```bash
vol3 -f TrueSecrets.raw windows.cmdline > cmdline.txt
```

Two processes immediately stood out:
- `TrueCrypt.exe` - encrypted volume software
- `7zFM.exe` - opening `C:\Users\IEUser\Documents\backup_development.zip`

This looked promising - developers often keep backups of their code.

## File Extraction

Used filescan to locate the ZIP file handle:
```bash
vol3 -f TrueSecrets.raw windows.filescan | findstr /i "backup"
```

Found the file at offset `0x843f6158`. Dumped it:
```bash
vol3 -f TrueSecrets.raw windows.dumpfiles --virtaddr 0x843f6158
```

Extracted the ZIP and found `development.tc` - a TrueCrypt container. Makes sense why TrueCrypt was running.

## TrueCrypt Password Recovery

The container is encrypted, but since we have a memory dump from when it was mounted, Volatility might have captured the passphrase:
```bash
vol3 -f TrueSecrets.raw windows.truecrypt.Passphrase
```

Bingo: `X2Hk2XbEJqWYsh8VdbSYg6WpG9g7`

Mounted the volume with VeraCrypt using this password.

## C2 Server Source Code

Inside the TrueCrypt volume found:
- `AgentServer.cs` - C# source code for the C2 server
- Three `.enc` files - encrypted session logs

The source code revealed the encryption scheme:
```csharp
private static string Encrypt(string pt)
{
    string key = "AKaPdSgV";
    string iv = "QeThWmYq";
    // ... DES encryption ...
}
```

DES encryption with hardcoded key and IV - classic OPSEC failure.

## Decrypting Session Logs

Wrote a quick Python script to decrypt the logs:
```python
from Crypto.Cipher import DES
import base64

def decrypt(ciphertext):
    key = b"AKaPdSgV"
    iv = b"QeThWmYq"
    cipher = DES.new(key, DES.MODE_CBC, iv)
    decrypted = cipher.decrypt(base64.b64decode(ciphertext))
    return decrypted.rstrip(b'\x00').decode('utf-8', errors='ignore')

for filename in os.listdir('.'):
    if filename.endswith('.enc'):
        with open(filename, 'r') as f:
            for line in f:
                if line.strip():
                    print(decrypt(line.strip()))
```

Ran it against all three encrypted session files. The flag was hiding in the third decrypted log file.

## Key Takeaways

- Volatility's TrueCrypt plugin can extract passphrases from memory
- Developers storing "encrypted backups" of sensitive code aren't safe if you capture their RAM
- Hardcoded crypto keys in source code = bad OPSEC
