#! /usr/bin/env python3
import os
import re
import socket
import sys

# Needs more testing FYI

# Check Kernel Release
def getRelease():
    return os.uname().release 

# Get Major / Minor patch numbers
def parseKernelVer(release):
    match = re.match(r'(\d+)\.(\d+)\.(\d+)', release)
    if match:
        return tuple(map(int, match.groups()))
    return None

# Checking for known vuln versions
def isVulnerable(ver):
    if not ver:
        return False
    major, minor, patch = ver

    # before 4.14 was before the vuln was introduced
    if major < 4 or (major == 4 and minor < 14):
        return False

    # Fixed points per stable branch (from public advisories)
    fixed = {
        (5, 10): 254,
        (5, 15): 204,
        (6, 1): 170,
        (6, 6): 137,
        (6, 12): 85,
        (6, 18): 22,
        (6, 19): 12,
    }

    if (major, minor) in fixed and patch >= fixed[(major, minor)]:
        return False

    if major >= 7:
        return False

    return True

# Checking socket for AF_ALG
def checkAFALGSupport():
    try:
        s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
        s.close()
        return True
    except OSError:
        return False

# Check /proc for aead mod 
def checkAlgifAeadMod():
    try:
        with open('/proc/modules', 'r') as f:
            for line in f:
                if line.startswith('algif_aead '):
                    return True
        return False
    except:
        return False

def main():
    print("Copy-Fail Vulnerabiltiy Checker (CVE-2026-31431)")
    print("Safe detection only without actual exploitation")

    # Kernel Info
    release = getRelease()
    print(f"[+] Kernel Release: {release}")

    ver = parseKernelVer(release)
    if ver:
        print(f"[+] Kernel Version: {ver[0]}.{ver[1]}.{ver[2]}")
    else:
        print(f"[-] Invalid kernel release format: {release}")
        return 1

    # Vulnerability status
    vulnerable = isVulnerable(ver)
    if vulnerable:
        print("[!] System appears VULNERABLE to copy-fail (CVE-2026-31431) apply the current mitigation and patch when available!")
    else:
        print("[+] System appears NOT VULNERABLE to copy-fail (CVE-2026-31431) based on Kernel version")

    # AF_ALG checks
    afalg_ok = checkAFALGSupport()
    if afalg_ok:
        print("[!] AF_ALG interface is available")
    else:
        print("[+] AF_ALG interface is unavailable (blocking vuln path)")
    
    # Loaded module check 
    aead_loaded = checkAlgifAeadMod()
    if aead_loaded:
        print("[!] ALGIF_AEAD module is currently loaded")
    else:
        print("[+] ALGIF_AEAD module is not loaded")

    print(" [i] For more information, see: https://ubuntu.com/blog/copy-fail-vulnerability-fixes-available")

if __name__ == "__main__":
    main()
