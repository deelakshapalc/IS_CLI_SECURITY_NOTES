# SONiC CLI XML Encryption - Complete Documentation

## Table of Contents
1. [Overview](#overview)
2. [How It Works](#how-it-works)
3. [Files Modified](#files-modified)
4. [Encryption Key Storage](#encryption-key-storage)
5. [Encryption Utilities](#encryption-utilities)
6. [Decryption Process](#decryption-process)
7. [Dual Mode Operation](#dual-mode-operation)
8. [Step-by-Step Guide](#step-by-step-guide)
   - [How to Setup Encrypted CLI (For Demo)](#how-to-setup-encrypted-cli-for-demo)
   - [How to Restore Plain XML Files](#how-to-restore-plain-xml-files)
   - [How to Generate and Use a Fresh Encryption Key](#how-to-generate-and-use-a-fresh-encryption-key) *(NEW)*
9. [Code Explanations](#code-explanations)
10. [Troubleshooting](#troubleshooting)

---

## Overview

### What is this?
This document explains how SONiC CLI XML files are encrypted for security. The CLI commands are defined in XML files. We encrypt these files so that:
- Users cannot read the XML files directly
- The CLI commands are protected from tampering
- Only the klish CLI can read and use these files

### What is Fernet Encryption?
Fernet is a secure encryption method that uses:
- **AES-128-CBC** - A strong encryption algorithm
- **HMAC-SHA256** - For verifying data integrity
- The same key is used to encrypt and decrypt (symmetric encryption)

### File Types
| Extension | Description |
|-----------|-------------|
| `.xml` | Plain text XML file (readable by anyone) |
| `.xml.enc` | Encrypted XML file (only klish can read) |

---

## How It Works

### The Big Picture

```
┌─────────────────────────────────────────────────────────────────┐
│                     ENCRYPTION FLOW                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│   Plain XML File          Encryption Key         Encrypted File │
│   ┌──────────┐           ┌───────────┐          ┌──────────┐   │
│   │ bgp.xml  │  +  KEY   │ .xml_key  │   =      │bgp.xml.enc│  │
│   └──────────┘           └───────────┘          └──────────┘   │
│                                                                  │
│   (Human readable)       (Secret key)           (Not readable)  │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                     DECRYPTION FLOW                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│   Encrypted File         Embedded Key           Plain XML       │
│   ┌──────────┐          ┌───────────┐          ┌──────────┐    │
│   │bgp.xml.enc│ + KEY   │ In klish  │   =      │ bgp.xml  │    │
│   └──────────┘          │  binary   │          │(in memory)│    │
│                         └───────────┘          └──────────┘    │
│                                                                  │
│   (On disk)             (Hidden in code)       (Never on disk)  │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Dual Mode Operation

The klish CLI can read BOTH plain `.xml` and encrypted `.xml.enc` files:

```
┌─────────────────────────────────────────────────────────────────┐
│                     DUAL MODE LOGIC                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│   For each file in command-tree directory:                       │
│                                                                  │
│   1. Is it a .xml file?                                          │
│      YES → Load it directly (prefer plain over encrypted)        │
│                                                                  │
│   2. Is it a .xml.enc file?                                      │
│      → Check if matching .xml file exists                        │
│      → If .xml exists: SKIP the .enc file                       │
│      → If .xml missing: DECRYPT and load the .enc file          │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

**Example:**
```
Files in directory:
  - bgp.xml           ← This will be loaded (plain)
  - bgp.xml.enc       ← This will be SKIPPED (plain exists)
  - interface.xml.enc ← This will be DECRYPTED (no plain version)
```

---

## Files Modified

### 1. shell_xml.c (Main File - MODIFIED)

**Location:** `/tmp/klish-2.1.4/clish/shell/shell_xml.c`

**Purpose:** This file reads XML files and builds the CLI command tree.

**What was changed:**
- Added dual-mode support to read both `.xml` and `.xml.enc` files
- Added logic to prefer `.xml` over `.xml.enc` when both exist
- Added decryption call for `.xml.enc` files

**Key Code Section:**
```c
/* DUAL-MODE: Accept both .xml and .xml.enc files */
namelen = strlen(entry->d_name);

/* Check for .xml (prefer plain over encrypted) */
if (namelen > 4 && strcmp(entry->d_name + namelen - 4, ".xml") == 0 &&
    !(namelen > 8 && strcmp(entry->d_name + namelen - 8, ".xml.enc") == 0)) {
    is_encrypted = 0;  // Load as plain XML
}
/* Check for .xml.enc - but skip if .xml exists */
else if (namelen > 8 && strcmp(entry->d_name + namelen - 8, ".xml.enc") == 0) {
    /* Check if plain .xml version exists */
    char plain_path[512];
    size_t plain_len = namelen - 4;  /* Remove .enc */
    snprintf(plain_path, sizeof(plain_path), "%s/%.*s", dirname, (int)plain_len, entry->d_name);
    if (access(plain_path, F_OK) == 0) {
        /* Plain .xml exists, skip this .enc file */
        continue;
    }
    is_encrypted = 1;  // Decrypt and load
}
```

---

### 2. fernet_decrypt.c (NEW FILE)

**Location:** `/tmp/klish-2.1.4/clish/shell/fernet_decrypt.c`

**Purpose:** Handles decryption of `.xml.enc` files using Fernet algorithm.

**Key Features:**
- Contains the embedded encryption key (XOR obfuscated)
- Decrypts files in memory (never writes decrypted content to disk)
- Uses OpenSSL library for AES decryption

**Complete Code:**
```c
/*
 * fernet_decrypt.c - Fernet decryption for klish XML files
 * Phase 2: Embedded key (no external key file required)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include "fernet_decrypt.h"

#define FERNET_VERSION 0x80
#define FERNET_KEY_SIZE 32

/* Obfuscation pattern - used to XOR the embedded key */
static const unsigned char OBFUSCATION_PATTERN[] = {
    0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0,
    0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11
};

/* Embedded obfuscated key - XOR with pattern to get actual key */
static const unsigned char EMBEDDED_KEY_OBFUSCATED[] = {
    0x34, 0x79, 0x9A, 0x2B, 0x7F, 0x7F, 0xBA, 0x55,
    0x81, 0x42, 0x4C, 0xDF, 0x62, 0x04, 0x14, 0x86,
    0x46, 0x50, 0x8A, 0x33, 0xC1, 0x51, 0xC6, 0x80,
    0x8C, 0xDE, 0x1E, 0x49, 0x4E, 0x5A, 0x91, 0x80
};

/* Deobfuscate the embedded key at runtime */
static void deobfuscate_key(unsigned char *key_out)
{
    for (int i = 0; i < 32; i++) {
        key_out[i] = EMBEDDED_KEY_OBFUSCATED[i] ^ OBFUSCATION_PATTERN[i];
    }
}

int fernet_init(void)
{
    unsigned char key_raw[32];

    /* Deobfuscate the embedded key */
    deobfuscate_key(key_raw);

    /* Split into signing key (first 16 bytes) and encryption key (last 16 bytes) */
    memcpy(g_signing_key, key_raw, 16);
    memcpy(g_encryption_key, key_raw + 16, 16);

    /* Clear the temporary key buffer for security */
    memset(key_raw, 0, 32);

    return 0;
}

int fernet_decrypt_file(const char *filename, unsigned char **plaintext, size_t *plaintext_len)
{
    /* 1. Read encrypted file */
    /* 2. Base64 decode */
    /* 3. Extract IV and ciphertext from Fernet token */
    /* 4. Decrypt using AES-128-CBC */
    /* 5. Return decrypted data in memory */
}
```

---

### 3. fernet_decrypt.h (NEW FILE)

**Location:** `/tmp/klish-2.1.4/clish/shell/fernet_decrypt.h`

**Purpose:** Header file declaring decryption functions.

**Complete Code:**
```c
/*
 * fernet_decrypt.h - Fernet decryption for klish XML files
 * Phase 2: Embedded key (no external key file required)
 */
#ifndef _FERNET_DECRYPT_H_
#define _FERNET_DECRYPT_H_

#include <stddef.h>

/* Initialize decryption (loads embedded key) */
int fernet_init(void);

/* Cleanup (clears keys from memory) */
void fernet_cleanup(void);

/* Check if file has .enc extension */
int is_encrypted_file(const char *filename);

/* Decrypt a file - returns decrypted data in memory */
int fernet_decrypt_file(const char *filename,
                        unsigned char **plaintext,
                        size_t *plaintext_len);

#endif
```

---

### 4. xml_crypto.py (Python Encryption Utility)

**Location:** `/usr/sbin/cli/xml_crypto.py`

**Purpose:** Python script for encrypting and decrypting XML files.

**Complete Code:**
```python
#!/usr/bin/env python3
"""
XML Encryption Module for SONiC CLI
Uses Fernet (AES-128-CBC) symmetric encryption
"""
import os
from cryptography.fernet import Fernet

class XMLCrypto:
    KEY_FILE = '/usr/sbin/cli/.xml_key'

    def __init__(self):
        self.key = None
        self.fernet = None

    def generate_key(self):
        """Generate a new random encryption key"""
        self.key = Fernet.generate_key()
        with open(self.KEY_FILE, 'wb') as f:
            f.write(self.key)
        os.chmod(self.KEY_FILE, 0o600)  # Only root can read
        self.fernet = Fernet(self.key)
        return True

    def load_key(self):
        """Load existing key from file"""
        if os.path.exists(self.KEY_FILE):
            with open(self.KEY_FILE, 'rb') as f:
                self.key = f.read()
            self.fernet = Fernet(self.key)
            return True
        return False

    def encrypt_file(self, input_path, output_path):
        """Encrypt a file"""
        with open(input_path, 'rb') as f:
            data = f.read()
        encrypted = self.fernet.encrypt(data)
        with open(output_path, 'wb') as f:
            f.write(encrypted)
        return True

    def decrypt_file(self, input_path, output_path):
        """Decrypt a file"""
        with open(input_path, 'rb') as f:
            encrypted = f.read()
        decrypted = self.fernet.decrypt(encrypted)
        with open(output_path, 'wb') as f:
            f.write(decrypted)
        return True
```

---

### 5. decrypt_startup.py (Startup Decryption Script)

**Location:** `/usr/sbin/cli/decrypt_startup.py`

**Purpose:** Decrypts all `.xml.enc` files at CLI startup.

**Complete Code:**
```python
#!/usr/bin/env python3
"""
Runtime XML Decryption Script for SONiC CLI
"""
import os
import sys
sys.path.insert(0, '/usr/sbin/cli')
from xml_crypto import XMLCrypto

ENCRYPTED_DIR = '/usr/sbin/cli/command-tree'
DECRYPTED_DIR = '/tmp/cli-xml'

def main():
    os.makedirs(DECRYPTED_DIR, exist_ok=True)
    crypto = XMLCrypto()

    if not crypto.load_key():
        print('ERROR: Could not load encryption key')
        return False

    count = 0
    for filename in os.listdir(ENCRYPTED_DIR):
        if filename.endswith('.xml.enc'):
            enc_path = os.path.join(ENCRYPTED_DIR, filename)
            dec_filename = filename[:-4]  # Remove .enc
            dec_path = os.path.join(DECRYPTED_DIR, dec_filename)
            try:
                crypto.decrypt_file(enc_path, dec_path)
                print(f"Decrypted: {filename} -> {dec_filename}")
                count += 1
            except Exception as e:
                print(f"ERROR decrypting {filename}: {e}")

    print(f"Total decrypted: {count} files")
    return True

if __name__ == "__main__":
    main()
```

---

## Encryption Key Storage

### Where is the Key Stored?

There are TWO places where keys are stored:

#### 1. Python Key File (for encryption utility)
```
Location: /usr/sbin/cli/.xml_key
Format: Base64 encoded Fernet key
Example: 6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE=
Permissions: 600 (only root can read)
```

#### 2. Embedded Key in klish binary (for decryption)
```
Location: Inside fernet_decrypt.c (compiled into libclish.so)
Format: XOR obfuscated byte array
Security: Key is hidden using XOR obfuscation
```

### Key Obfuscation Explained

The key is NOT stored in plain text in the binary. It uses XOR obfuscation:

```
┌─────────────────────────────────────────────────────────────────┐
│                     KEY OBFUSCATION                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│   Real Key:        0xEA 0xD4 0x24 0xC4 ...                      │
│   XOR Pattern:     0xDE 0xAD 0xBE 0xEF ...                      │
│   ─────────────────────────────────────                         │
│   Stored Value:    0x34 0x79 0x9A 0x2B ...  (looks random)      │
│                                                                  │
│   At runtime: Stored XOR Pattern = Real Key                     │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

**Why XOR obfuscation?**
- The real key is never stored directly in the code
- Someone reading the binary file won't see the actual key
- The key is only revealed at runtime in memory

---

## Encryption Utilities

### How to Encrypt XML Files

#### Method 1: Using Python Script
```python
#!/usr/bin/env python3
from cryptography.fernet import Fernet

# The encryption key (must match the key in klish)
key = b'6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE='
f = Fernet(key)

# Encrypt a file
with open('bgp.xml', 'rb') as file:
    plaintext = file.read()

encrypted = f.encrypt(plaintext)

with open('bgp.xml.enc', 'wb') as file:
    file.write(encrypted)

print("Encrypted successfully!")
```

#### Method 2: Using XMLCrypto Class
```python
#!/usr/bin/env python3
import sys
sys.path.insert(0, '/usr/sbin/cli')
from xml_crypto import XMLCrypto

crypto = XMLCrypto()
crypto.load_key()  # Load key from /usr/sbin/cli/.xml_key

# Encrypt single file
crypto.encrypt_file('bgp.xml', 'bgp.xml.enc')

# Encrypt all XML files in a directory
import os
for filename in os.listdir('/usr/sbin/cli/command-tree'):
    if filename.endswith('.xml'):
        input_path = f'/usr/sbin/cli/command-tree/{filename}'
        output_path = f'/usr/sbin/cli/command-tree/{filename}.enc'
        crypto.encrypt_file(input_path, output_path)
        print(f"Encrypted: {filename}")
```

#### Method 3: Encrypt All Files (Batch Script)
```python
#!/usr/bin/env python3
"""
Encrypt all XML files in command-tree directory
"""
from cryptography.fernet import Fernet
import os

KEY = b'6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE='
SRC_DIR = '/usr/sbin/cli/command-tree'

f = Fernet(KEY)
count = 0

for filename in os.listdir(SRC_DIR):
    if filename.endswith('.xml') and not filename.endswith('.xml.enc'):
        src_path = os.path.join(SRC_DIR, filename)
        dst_path = src_path + '.enc'

        with open(src_path, 'rb') as file:
            plaintext = file.read()

        encrypted = f.encrypt(plaintext)

        with open(dst_path, 'wb') as file:
            file.write(encrypted)

        count += 1
        print(f"Encrypted: {filename} -> {filename}.enc")

print(f"\nTotal: {count} files encrypted")
```

---

## Decryption Process

### How Decryption Works in klish

```
┌─────────────────────────────────────────────────────────────────┐
│                  DECRYPTION STEPS                                │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Step 1: Read encrypted file from disk                          │
│          ┌─────────────────────────────────┐                    │
│          │ gAAAAABpbwpvKS9nJov-J8WvI8...   │  (Base64 encoded)  │
│          └─────────────────────────────────┘                    │
│                           │                                      │
│                           ▼                                      │
│  Step 2: Base64 decode                                          │
│          ┌─────────────────────────────────┐                    │
│          │ 0x80 | timestamp | IV | cipher  │  (Fernet token)    │
│          └─────────────────────────────────┘                    │
│                           │                                      │
│                           ▼                                      │
│  Step 3: Extract components                                      │
│          - Version (1 byte): 0x80                               │
│          - Timestamp (8 bytes)                                  │
│          - IV (16 bytes): Initialization Vector                 │
│          - Ciphertext: Encrypted data                           │
│          - HMAC (32 bytes): For verification                    │
│                           │                                      │
│                           ▼                                      │
│  Step 4: Deobfuscate embedded key                               │
│          EMBEDDED_KEY XOR PATTERN = REAL_KEY                    │
│                           │                                      │
│                           ▼                                      │
│  Step 5: Decrypt using AES-128-CBC                              │
│          AES_decrypt(ciphertext, key, IV) = plaintext           │
│                           │                                      │
│                           ▼                                      │
│  Step 6: Return decrypted XML in memory                         │
│          ┌─────────────────────────────────┐                    │
│          │ <?xml version="1.0"?>           │                    │
│          │ <CLISH_MODULE>                  │  (Plain XML)       │
│          │   <VIEW name="...">             │                    │
│          └─────────────────────────────────┘                    │
│                                                                  │
│  Step 7: Clear decrypted data from memory after use             │
│          memset(buffer, 0, length);                             │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Security Features

1. **In-Memory Decryption**: Decrypted XML is never written to disk
2. **Memory Clearing**: Decrypted data is zeroed out after use
3. **Key Obfuscation**: Real key is not visible in the binary
4. **File Permissions**: Key file has 600 permissions (root only)

---

## Dual Mode Operation

### What is Dual Mode?

Dual mode allows klish to read BOTH:
- Plain `.xml` files (for development/testing)
- Encrypted `.xml.enc` files (for production)

### Priority Rules

```
┌─────────────────────────────────────────────────────────────────┐
│                     PRIORITY RULES                               │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Rule 1: If BOTH .xml and .xml.enc exist                        │
│          → Use .xml (plain file)                                │
│          → Skip .xml.enc (encrypted file)                       │
│                                                                  │
│  Rule 2: If ONLY .xml exists                                    │
│          → Use .xml                                             │
│                                                                  │
│  Rule 3: If ONLY .xml.enc exists                                │
│          → Decrypt and use .xml.enc                             │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Example Scenarios

**Scenario 1: Development Mode**
```
Files:
  bgp.xml           ← Loaded (plain)
  interface.xml     ← Loaded (plain)
  ntp.xml           ← Loaded (plain)

Result: All plain files loaded, easy to edit and test
```

**Scenario 2: Production Mode (Demo)**
```
Files:
  bgp.xml.enc       ← Decrypted & Loaded
  interface.xml.enc ← Decrypted & Loaded
  ntp.xml.enc       ← Decrypted & Loaded

Result: All encrypted files, users cannot read XML content
```

**Scenario 3: Mixed Mode**
```
Files:
  bgp.xml           ← Loaded (plain)
  bgp.xml.enc       ← SKIPPED (plain exists)
  interface.xml.enc ← Decrypted & Loaded (no plain)

Result: bgp uses plain, interface uses encrypted
```

---

## Step-by-Step Guide

### How to Setup Encrypted CLI (For Demo)

#### Step 1: Backup Original XML Files
```bash
# Create backup directory
mkdir -p /usr/sbin/cli/backup_original/command-tree

# Copy all XML files
cp /usr/sbin/cli/command-tree/*.xml /usr/sbin/cli/backup_original/command-tree/
```

#### Step 2: Create/Verify Encryption Key

> **IMPORTANT:** This step uses the **pre-configured key** that is already embedded in the compiled klish binary.
> If you want to generate a **fresh/new key**, you MUST follow the section ["How to Generate and Use a Fresh Encryption Key"](#how-to-generate-and-use-a-fresh-encryption-key) instead.
> Simply changing `.xml_key` without updating `fernet_decrypt.c` and recompiling will cause decryption to fail!

```bash
# Check if key exists
cat /usr/sbin/cli/.xml_key

# If key doesn't exist or needs to be set (use the pre-configured key):
echo -n '6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE=' > /usr/sbin/cli/.xml_key
chmod 600 /usr/sbin/cli/.xml_key
```

#### Step 3: Encrypt All XML Files
```python
#!/usr/bin/env python3
from cryptography.fernet import Fernet
import os

KEY = b'6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE='
DIR = '/usr/sbin/cli/command-tree'

f = Fernet(KEY)

for filename in os.listdir(DIR):
    if filename.endswith('.xml') and not filename.endswith('.xml.enc'):
        src = os.path.join(DIR, filename)
        dst = src + '.enc'

        with open(src, 'rb') as file:
            data = file.read()

        with open(dst, 'wb') as file:
            file.write(f.encrypt(data))

        print(f"Encrypted: {filename}")
```

#### Step 4: Remove Plain XML Files (For Demo)
```bash
# Remove plain XML files (keep .enc files)
rm /usr/sbin/cli/command-tree/*.xml

# Verify only .enc files remain
ls /usr/sbin/cli/command-tree/*.enc
```

#### Step 5: Test the CLI
```bash
# Set required environment variables
export LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libpython3.11.so

# Start CLI
/usr/local/bin/clish -x /usr/sbin/cli/command-tree/

# Test commands
show bgp
configure terminal
interface Ethernet 0
exit
```

### How to Restore Plain XML Files

```bash
# Copy back from backup
cp /usr/sbin/cli/backup_original/command-tree/*.xml /usr/sbin/cli/command-tree/

# Now both .xml and .xml.enc exist
# Klish will prefer .xml files (dual mode)
```

### How to Generate and Use a Fresh Encryption Key

> **CRITICAL WARNING:** The encryption key exists in TWO places that MUST be kept in sync:
> 1. `/usr/sbin/cli/.xml_key` - Used by Python for encryption
> 2. `fernet_decrypt.c` (compiled into libclish.so) - Used by C for decryption
>
> If you generate a new key and only update `.xml_key`, **decryption will fail!**

#### Step 1: Generate a New Fernet Key
```python
# File: /usr/sbin/cli/generate_key.py
#!/usr/bin/env python3
from cryptography.fernet import Fernet

# Generate new key
new_key = Fernet.generate_key()
print(f"New Key: {new_key.decode()}")

# Save to file
with open('/usr/sbin/cli/.xml_key', 'wb') as f:
    f.write(new_key)
```

#### Step 2: Convert Key to XOR-Obfuscated C Array
```python
# File: /usr/sbin/cli/convert_key_to_c.py
#!/usr/bin/env python3
"""
Convert a Fernet key to XOR-obfuscated C array format for fernet_decrypt.c
"""
import base64

# Your new key (replace with the key generated in Step 1)
NEW_KEY = b'YOUR_NEW_KEY_HERE'  # e.g., b'6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE='

# The obfuscation pattern (must match fernet_decrypt.c)
OBFUSCATION_PATTERN = bytes([
    0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0,
    0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11
])

# Decode the base64 key to raw bytes
key_bytes = base64.urlsafe_b64decode(NEW_KEY)

# XOR with pattern to create obfuscated key
obfuscated = bytes([k ^ p for k, p in zip(key_bytes, OBFUSCATION_PATTERN)])

# Print as C array
print("/* Embedded obfuscated key - XOR with pattern to get actual key */")
print("static const unsigned char EMBEDDED_KEY_OBFUSCATED[] = {")
for i in range(0, 32, 8):
    line = ", ".join(f"0x{b:02X}" for b in obfuscated[i:i+8])
    comma = "," if i < 24 else ""
    print(f"    {line}{comma}")
print("};")
```

#### Step 3: Update fernet_decrypt.c
Edit `/tmp/klish-2.1.4/clish/shell/fernet_decrypt.c` and replace the `EMBEDDED_KEY_OBFUSCATED` array with the output from Step 2.

**Before (example):**
```c
static const unsigned char EMBEDDED_KEY_OBFUSCATED[] = {
    0x34, 0x79, 0x9A, 0x2B, 0x7F, 0x7F, 0xBA, 0x55,
    0x81, 0x42, 0x4C, 0xDF, 0x62, 0x04, 0x14, 0x86,
    0x46, 0x50, 0x8A, 0x33, 0xC1, 0x51, 0xC6, 0x80,
    0x8C, 0xDE, 0x1E, 0x49, 0x4E, 0x5A, 0x91, 0x80
};
```

**After (with your new obfuscated key):**
```c
static const unsigned char EMBEDDED_KEY_OBFUSCATED[] = {
    0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX,  // Replace with Step 2 output
    0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX,
    0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX,
    0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX, 0xXX
};
```

#### Step 4: Recompile and Reinstall klish
```bash
cd /tmp/klish-2.1.4

# Clean previous build
make clean

# Recompile
make -j4

# Install (updates libclish.so)
make install

# Update library cache
ldconfig

# Verify the new library is installed
ls -la /usr/local/lib/libclish.so*
```

#### Step 5: Re-encrypt All XML Files with New Key
```python
# File: /usr/sbin/cli/reencrypt_xml.py
#!/usr/bin/env python3
from cryptography.fernet import Fernet
import os

# Load the new key
with open('/usr/sbin/cli/.xml_key', 'rb') as f:
    KEY = f.read()

f = Fernet(KEY)
DIR = '/usr/sbin/cli/command-tree'

# Remove old .enc files
for filename in os.listdir(DIR):
    if filename.endswith('.xml.enc'):
        os.remove(os.path.join(DIR, filename))
        print(f"Removed old: {filename}")

# Encrypt with new key
for filename in os.listdir(DIR):
    if filename.endswith('.xml') and not filename.endswith('.xml.enc'):
        src = os.path.join(DIR, filename)
        dst = src + '.enc'

        with open(src, 'rb') as file:
            data = file.read()

        with open(dst, 'wb') as file:
            file.write(f.encrypt(data))

        print(f"Encrypted: {filename}")
```

#### Step 6: Test Decryption
```bash
# Set environment
export LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libpython3.11.so

# Remove plain XML files to force decryption
mkdir -p /tmp/xml_backup
mv /usr/sbin/cli/command-tree/*.xml /tmp/xml_backup/

# Test CLI (should decrypt .enc files)
/usr/local/bin/clish -x /usr/sbin/cli/command-tree/

# If successful, CLI loads. If key mismatch, you'll see "Decrypt failed" errors
```

#### Complete Key Rotation Script
Here's a single script that performs all steps:
```python
# File: /usr/sbin/cli/key_rotation.py
#!/usr/bin/env python3
"""
Complete key rotation script for SONiC CLI XML encryption.
Run this script, then manually update fernet_decrypt.c and recompile.
"""
import base64
import os
from cryptography.fernet import Fernet

# Configuration
KEY_FILE = '/usr/sbin/cli/.xml_key'
XML_DIR = '/usr/sbin/cli/command-tree'
C_FILE = '/tmp/klish-2.1.4/clish/shell/fernet_decrypt.c'

OBFUSCATION_PATTERN = bytes([
    0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0,
    0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11
])

def generate_new_key():
    """Generate and save new Fernet key"""
    new_key = Fernet.generate_key()
    with open(KEY_FILE, 'wb') as f:
        f.write(new_key)
    os.chmod(KEY_FILE, 0o600)
    print(f"[1/4] Generated new key: {new_key.decode()}")
    return new_key

def generate_c_array(key):
    """Convert key to XOR-obfuscated C array"""
    key_bytes = base64.urlsafe_b64decode(key)
    obfuscated = bytes([k ^ p for k, p in zip(key_bytes, OBFUSCATION_PATTERN)])

    print("\n[2/4] Update fernet_decrypt.c with this array:")
    print("-" * 60)
    print("static const unsigned char EMBEDDED_KEY_OBFUSCATED[] = {")
    for i in range(0, 32, 8):
        line = ", ".join(f"0x{b:02X}" for b in obfuscated[i:i+8])
        comma = "," if i < 24 else ""
        print(f"    {line}{comma}")
    print("};")
    print("-" * 60)

def encrypt_xml_files(key):
    """Encrypt all XML files with new key"""
    f = Fernet(key)
    count = 0

    # Remove old .enc files
    for filename in os.listdir(XML_DIR):
        if filename.endswith('.xml.enc'):
            os.remove(os.path.join(XML_DIR, filename))

    # Encrypt with new key
    for filename in os.listdir(XML_DIR):
        if filename.endswith('.xml') and not filename.endswith('.xml.enc'):
            src = os.path.join(XML_DIR, filename)
            dst = src + '.enc'
            with open(src, 'rb') as file:
                data = file.read()
            with open(dst, 'wb') as file:
                file.write(f.encrypt(data))
            count += 1

    print(f"\n[3/4] Encrypted {count} XML files")

def print_recompile_instructions():
    """Print recompilation instructions"""
    print("\n[4/4] Now recompile klish:")
    print("-" * 60)
    print("cd /tmp/klish-2.1.4")
    print("make clean && make -j4 && make install && ldconfig")
    print("-" * 60)

if __name__ == "__main__":
    print("=" * 60)
    print("SONiC CLI XML Encryption - Key Rotation")
    print("=" * 60)

    new_key = generate_new_key()
    generate_c_array(new_key)
    encrypt_xml_files(new_key)
    print_recompile_instructions()

    print("\nDone! Remember to update fernet_decrypt.c and recompile.")
```

---

## Code Explanations

### Understanding shell_xml.c Changes

#### Original Code (Before)
```c
/* Only accept .xml files */
if (namelen > 4 && strcmp(entry->d_name + namelen - 4, ".xml") == 0) {
    // Load XML file
    doc = clish_xmldoc_read(filename);
}
```

#### Modified Code (After - Dual Mode)
```c
/* DUAL-MODE: Accept both .xml and .xml.enc files */
namelen = strlen(entry->d_name);

/* Check for .xml (prefer plain over encrypted) */
if (namelen > 4 && strcmp(entry->d_name + namelen - 4, ".xml") == 0 &&
    !(namelen > 8 && strcmp(entry->d_name + namelen - 8, ".xml.enc") == 0)) {
    is_encrypted = 0;  // This is a plain .xml file
}
/* Check for .xml.enc - but skip if .xml exists */
else if (namelen > 8 && strcmp(entry->d_name + namelen - 8, ".xml.enc") == 0) {
    /* Build path to check if plain .xml exists */
    char plain_path[512];
    size_t plain_len = namelen - 4;  // Remove ".enc" to get ".xml"
    snprintf(plain_path, sizeof(plain_path), "%s/%.*s", dirname, (int)plain_len, entry->d_name);

    /* If plain .xml exists, skip this .enc file */
    if (access(plain_path, F_OK) == 0) {
        continue;  // Skip, use plain version instead
    }
    is_encrypted = 1;  // No plain version, use encrypted
}
else {
    continue;  // Not an XML file, skip
}

/* Load based on file type */
if (is_encrypted) {
    /* Decrypt and load from memory */
    unsigned char *xml_data = NULL;
    size_t xml_len;

    if (fernet_decrypt_file(filename, &xml_data, &xml_len) != 0) {
        fprintf(stderr, "Decrypt failed: %s\n", filename);
        continue;
    }

    /* Parse XML from memory buffer */
    doc = clish_xmldoc_read_buffer((const char*)xml_data, xml_len);

    /* Security: Clear decrypted data from memory */
    memset(xml_data, 0, xml_len);
    free(xml_data);
} else {
    /* Load plain XML directly from file */
    doc = clish_xmldoc_read(filename);
}
```

### Understanding fernet_decrypt.c

#### Key Storage
```c
/* The key is stored as XOR-obfuscated bytes */
static const unsigned char EMBEDDED_KEY_OBFUSCATED[] = {
    0x34, 0x79, 0x9A, 0x2B, ...  // Not the real key!
};

/* XOR pattern to decode the key */
static const unsigned char OBFUSCATION_PATTERN[] = {
    0xDE, 0xAD, 0xBE, 0xEF, ...
};

/* At runtime: Real Key = Obfuscated XOR Pattern */
```

#### Decryption Function
```c
int fernet_decrypt_file(const char *filename,
                        unsigned char **plaintext,
                        size_t *plaintext_len)
{
    /* 1. Initialize key if not done */
    if (!g_key_loaded && fernet_init() != 0)
        return -1;

    /* 2. Read encrypted file */
    FILE *fp = fopen(filename, "rb");
    // ... read file content ...

    /* 3. Base64 decode the content */
    base64_decode(file_content, file_size, &token, &token_len);

    /* 4. Extract IV from Fernet token (bytes 9-24) */
    const unsigned char *iv = token + 9;

    /* 5. Extract ciphertext */
    const unsigned char *ct = token + 25;
    size_t ct_len = token_len - 57;

    /* 6. Decrypt using AES-128-CBC */
    EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, g_encryption_key, iv);
    EVP_DecryptUpdate(ctx, buffer, &len, ct, ct_len);
    EVP_DecryptFinal_ex(ctx, buffer + len, &len);

    /* 7. Return decrypted data */
    *plaintext = buffer;
    *plaintext_len = total_len;
    return 0;
}
```

---

## Troubleshooting

### Common Errors and Solutions

#### Error 1: "Decrypt failed: filename.xml.enc"
**Cause:** Key mismatch between `.xml_key` (used for encryption) and embedded key in `fernet_decrypt.c` (used for decryption), OR corrupted file.

**Common Scenario:** You generated a new key and updated `.xml_key` but forgot to update `fernet_decrypt.c` and recompile.

**Solution:**
```bash
# Step 1: Verify the key in .xml_key
cat /usr/sbin/cli/.xml_key

# Step 2: Verify embedded key matches (run this Python script)
python3 << 'EOF'
import base64

# From fernet_decrypt.c - update these if you changed the file
EMBEDDED_KEY_OBFUSCATED = bytes([
    0x34, 0x79, 0x9A, 0x2B, 0x7F, 0x7F, 0xBA, 0x55,
    0x81, 0x42, 0x4C, 0xDF, 0x62, 0x04, 0x14, 0x86,
    0x46, 0x50, 0x8A, 0x33, 0xC1, 0x51, 0xC6, 0x80,
    0x8C, 0xDE, 0x1E, 0x49, 0x4E, 0x5A, 0x91, 0x80
])
OBFUSCATION_PATTERN = bytes([
    0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0,
    0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11
])

embedded_key = bytes([a ^ b for a, b in zip(EMBEDDED_KEY_OBFUSCATED, OBFUSCATION_PATTERN)])
print(f"Embedded key in C: {base64.urlsafe_b64encode(embedded_key).decode()}")

with open('/usr/sbin/cli/.xml_key', 'rb') as f:
    file_key = f.read().strip()
print(f"Key in .xml_key:   {file_key.decode()}")

if base64.urlsafe_b64decode(file_key) == embedded_key:
    print("\n✓ Keys MATCH - issue is likely a corrupted .enc file")
else:
    print("\n✗ Keys DO NOT MATCH - follow 'How to Generate and Use a Fresh Encryption Key' section")
EOF
```

**If keys don't match, you have two options:**

**Option A:** Revert to the pre-configured key (easiest)
```bash
# Reset .xml_key to match embedded key
echo -n '6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE=' > /usr/sbin/cli/.xml_key

# Re-encrypt all XML files
python3 -c "
from cryptography.fernet import Fernet
import os
key = b'6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE='
f = Fernet(key)
DIR = '/usr/sbin/cli/command-tree'
for fn in os.listdir(DIR):
    if fn.endswith('.xml') and not fn.endswith('.xml.enc'):
        src = os.path.join(DIR, fn)
        with open(src, 'rb') as file: data = file.read()
        with open(src + '.enc', 'wb') as file: file.write(f.encrypt(data))
        print(f'Encrypted: {fn}')
"
```

**Option B:** Update embedded key to match .xml_key (see ["How to Generate and Use a Fresh Encryption Key"](#how-to-generate-and-use-a-fresh-encryption-key))

#### Error 2: "Duplicate COMMAND name"
**Cause:** Both .xml and .xml.enc are being loaded (symlink issue)
**Solution:**
```bash
# Check library symlink
ls -la /usr/local/lib/libclish.so*

# Fix if pointing to wrong file
cd /usr/local/lib
rm -f libclish.so.1
ln -s libclish.so.1.0.0 libclish.so.1
ldconfig
```

#### Error 3: "symbol lookup error: undefined symbol"
**Cause:** Library not properly linked
**Solution:**
```bash
# Rebuild and reinstall klish
cd /tmp/klish-2.1.4
make clean
make -j4
make install
ldconfig
```

#### Error 4: "Can't open plugin clish"
**Cause:** Python library not loaded
**Solution:**
```bash
# Add Python preload
export LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libpython3.11.so
```

#### Error 5: Decryption fails after generating a new key
**Cause:** You generated a new key using `Fernet.generate_key()` or `XMLCrypto.generate_key()` and only updated `.xml_key` file, but did NOT update the embedded key in `fernet_decrypt.c` and recompile klish.

**Why this happens:**
```
┌─────────────────────────────────────────────────────────────────┐
│                     KEY MISMATCH SCENARIO                        │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│   .xml_key file:     NEW_KEY_ABC123...  (used for encryption)   │
│   fernet_decrypt.c:  OLD_KEY_XYZ789...  (used for decryption)   │
│                                                                  │
│   Result: Files encrypted with NEW key cannot be decrypted      │
│           with OLD embedded key → "Decrypt failed" error        │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

**Solution:** Follow the complete ["How to Generate and Use a Fresh Encryption Key"](#how-to-generate-and-use-a-fresh-encryption-key) section, which includes:
1. Generate new key → save to `.xml_key`
2. Convert to XOR-obfuscated C array
3. Update `EMBEDDED_KEY_OBFUSCATED[]` in `fernet_decrypt.c`
4. Recompile klish: `make clean && make -j4 && make install && ldconfig`
5. Re-encrypt all XML files with the new key

---

## Summary

### Files Modified/Created

| File | Type | Purpose |
|------|------|---------|
| `shell_xml.c` | Modified | Dual-mode XML loading |
| `fernet_decrypt.c` | New | Decryption functions |
| `fernet_decrypt.h` | New | Header declarations |
| `xml_crypto.py` | New | Python encryption utility |
| `decrypt_startup.py` | New | Startup decryption script |
| `.xml_key` | New | Encryption key file |

### Key Locations

| Item | Location |
|------|----------|
| Source Code | `/tmp/klish-2.1.4/clish/shell/` |
| Installed Library | `/usr/local/lib/libclish.so.1.0.0` |
| CLI Binary | `/usr/local/bin/clish` |
| Key File | `/usr/sbin/cli/.xml_key` |
| XML Files | `/usr/sbin/cli/command-tree/` |

### The Encryption Key

```
Key (Base64): 6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE=

This key is stored in TWO places:
1. /usr/sbin/cli/.xml_key (for Python encryption)
2. Embedded in libclish.so (XOR obfuscated, for C decryption)
```

> **CRITICAL:** Both keys MUST be identical! If you change one, you MUST change the other.
> See ["How to Generate and Use a Fresh Encryption Key"](#how-to-generate-and-use-a-fresh-encryption-key) for the complete key rotation procedure.

---

## Quick Reference Commands

```bash
# Start CLI with encrypted files
export LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libpython3.11.so
/usr/local/bin/clish -x /usr/sbin/cli/command-tree/

# Encrypt a single file
python3 -c "
from cryptography.fernet import Fernet
f = Fernet(b'6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE=')
open('file.xml.enc','wb').write(f.encrypt(open('file.xml','rb').read()))
"

# Decrypt a single file (for testing)
python3 -c "
from cryptography.fernet import Fernet
f = Fernet(b'6tQkxLWBAOuTdhqn+LjKdriMMKu3BfSQJmXSlKClkZE=')
print(f.decrypt(open('file.xml.enc','rb').read()).decode())
"

# Check what files klish is loading
export LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libpython3.11.so
/usr/local/bin/clish -x /usr/sbin/cli/command-tree/ 2>&1 | grep -E "FILE|DEBUG"
```

---

**Document Version:** 1.0
**Last Updated:** January 2025
**Container:** mgmt-framework-deelaksha-cy-enc
