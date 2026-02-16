# most of this is wrapper code around the 'cryptography' library and liboqs.
# reference:
#     - https://cryptography.io/en/latest/
#     - https://github.com/open-quantum-safe/liboqs-python

import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# try to import liboqs for post-quantum stuff, this might not be installed on all systems
try:
    import oqs
    PQC_AVAILABLE = True
except ImportError:
    oqs = None
    PQC_AVAILABLE = False

def pqc_available():
    # checks if liboqs is installed
    return PQC_AVAILABLE

def get_supported_kems():
    # get list of KEM algorithms that liboqs supports
    if not PQC_AVAILABLE:
        return []
    return list(oqs.get_enabled_kem_mechanisms())

def get_supported_sigs():
    # get list of signature algorithms that liboqs supports
    if not PQC_AVAILABLE:
        return []
    return list(oqs.get_enabled_sig_mechanisms())


# AES-GCM (symmetric encryption)

# AES-GCM gives us encryption + authentication in one shot.
# The 'tag' at the end of ciphertext lets us detect tampering.
# Key sizes: 16, 24, or 32 bytes (128, 192, 256 bit)
# Nonce: 12 bytes, MUST be unique for each encryption with same key

def aes_generate_key(key_size=32):
    # this will generate random AES key. Default is 256-bit
    if key_size not in (16, 24, 32):
        raise ValueError("key_size must be 16, 24, or 32")
    return os.urandom(key_size)

def aes_encrypt(plaintext, key, aad=b"", nonce=None):
    # Encrypt with AES-GCM.
    # returns (nonce, ciphertext) - need both for decryption
    if nonce is None:
        nonce = os.urandom(12)  # 96 bits, standard for GCM
    
    cipher = AESGCM(key)
    ciphertext = cipher.encrypt(nonce, plaintext, aad)
    return nonce, ciphertext

def aes_decrypt(key, nonce, ciphertext, aad=b""):
    # Decrypt AES-GCM ciphertext and raises InvalidTag if authentication fails (tampered data)

    cipher = AESGCM(key)
    return cipher.decrypt(nonce, ciphertext, aad)

# RSA

# RSA can do encryption (OAEP) and signatures (PKCS1v15).
# Important: RSA encryption has a size limit! For 2048-bit key with SHA256
# padding, max plaintext is around 190 bytes. Use hybrid encryption for
# larger data.

def rsa_generate_keypair(bits=2048):
    # generate RSA keypair. Returns private key object.
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=bits,
    )

def rsa_export_private_pem(private_key):
    # export private key to PEM format
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

def rsa_export_public_pem(private_key):
    # to export public key to PEM format
    public_key = private_key.public_key()
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

def rsa_encrypt(public_pem, plaintext):
    # Encrypt with RSA-OAEP, but WARNING: plaintext must be small (~190 bytes for 2048-bit key)

    public_key = serialization.load_pem_public_key(public_pem)
    return public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_decrypt(private_pem, ciphertext):
    """Decrypt RSA-OAEP ciphertext."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

def rsa_sign(private_pem, message):
    """Sign message with RSA. Uses PKCS1v15 padding + SHA256."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    return private_key.sign(
        message,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )

def rsa_verify(public_pem, message, signature):
    """Verify RSA signature. Returns True/False."""
    public_key = serialization.load_pem_public_key(public_pem)
    try:
        public_key.verify(
            signature,
            message,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False

# ECDSA P-256
# Elliptic curve signatures - much faster than RSA and smaller signatures.
# P-256 is the NIST curve, widely used in TLS.

def ecdsa_generate_keypair():
    # generate ECDSA P-256 keypair
    return ec.generate_private_key(ec.SECP256R1())

def ecdsa_export_private_pem(private_key):
    # export ECDSA private key to PEM
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

def ecdsa_export_public_pem(private_key):
    # Export ECDSA public key to PEM
    public_key = private_key.public_key()
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

def ecdsa_sign(private_pem, message):
    # sign with ECDSA P-256
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    return private_key.sign(message, ec.ECDSA(hashes.SHA256()))

def ecdsa_verify(public_pem, message, signature):
    # verify ECDSA signature. Returns True/False
    public_key = serialization.load_pem_public_key(public_pem)
    try:
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False

# X25519 + AES-GCM (ECIES-style encryption)

# This combines elliptic curve Diffie-Hellman with AES for encryption.
# X25519 is faster than P-256 ECDH and has a simpler API.
# How it works:
# 1. Generate ephemeral keypair
# 2. Do DH with recipient's public key to get shared secret
# 3. Derive AES key from shared secret using HKDF
# 4. Encrypt the actual data with AES-GCM

# The recipient can reverse this using their private key.

def x25519_generate_keypair():
    # Generate X25519 keypair for key exchange. returns (public_bytes, private_bytes) - both are 32 bytes
    private = x25519.X25519PrivateKey.generate()
    public = private.public_key()
    
    public_bytes = public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    private_bytes = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return public_bytes, private_bytes

def x25519_shared_secret(my_private, their_public):
    """Compute shared secret via Diffie-Hellman."""
    private = x25519.X25519PrivateKey.from_private_bytes(my_private)
    public = x25519.X25519PublicKey.from_public_bytes(their_public)
    return private.exchange(public)

def ecies_x25519_encrypt(plaintext, recipient_public, aad=b""):
    # ECIES encryption using X25519 + HKDF + AES-GCM., it will return (ephemeral_public, nonce, ciphertext)
    # Recipient needs all three plus their private key to decrypt

    # generate one-time keypair for this message
    eph_public, eph_private = x25519_generate_keypair()
    
    # compute shared secret with recipient
    shared = x25519_shared_secret(eph_private, recipient_public)
    
    # derive AES key using HKDF
    # (HKDF is the standard way to turn a DH secret into a usable key)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"X25519-ECIES",  # context string
    )
    aes_key = hkdf.derive(shared)
    
    # encrypt with AES-GCM
    nonce, ciphertext = aes_encrypt(plaintext, aes_key, aad)
    
    return eph_public, nonce, ciphertext

def ecies_x25519_decrypt(eph_public, recipient_private, nonce, ciphertext, aad=b""):
    # ECIES decryption - reverse of encrypt
    # compute same shared secret
    shared = x25519_shared_secret(recipient_private, eph_public)
    
    # derive same AES key
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"X25519-ECIES",
    )
    aes_key = hkdf.derive(shared)
    
    # decrypt
    return aes_decrypt(aes_key, nonce, ciphertext, aad)

# Post-Quantum KEM (Kyber)

# Kyber is a lattice-based key encapsulation mechanism.
# It's one of the algorithms NIST selected for post-quantum crypto.
# KEM works differently than RSA encryption:
#   - encapsulate(public_key) -> (ciphertext, shared_secret)
#   - decapsulate(secret_key, ciphertext) -> shared_secret
# You then use the shared_secret with AES to encrypt actual data.
# Kyber768 is the recommended variant (192-bit security level).

def pqc_kem_keypair(alg="Kyber768"):
    # generate Kyber keypair. Returns (public_key, secret_key)
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not installed")
    
    with oqs.KeyEncapsulation(alg) as kem:
        public_key = kem.generate_keypair()
        secret_key = kem.export_secret_key()
    
    return public_key, secret_key

def pqc_kem_encapsulate(public_key, alg="Kyber768"):
    # Encapsulate - creates ciphertext and shared secret from public key (this is what the sender does)
    # Returns (ciphertext, shared_secret)
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not installed")
    
    with oqs.KeyEncapsulation(alg) as kem:
        ciphertext, shared_secret = kem.encap_secret(public_key)
    
    return ciphertext, shared_secret

def pqc_kem_decapsulate(secret_key, ciphertext, alg="Kyber768"):
    # Decapsulate - recovers shared secret using secret key.
    # This is what the recipient does.
    # Returns shared_secret (it should match what encapsulate produced)

    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not installed")
    
    with oqs.KeyEncapsulation(alg, secret_key=secret_key) as kem:
        shared_secret = kem.decap_secret(ciphertext)
    
    return shared_secret

# Post-Quantum Signatures (Dilithium, SPHINCS+)

# Dilithium: lattice-based, fast, moderate signature size (~2.4KB)
# SPHINCS+: hash-based, slower but very conservative security assumptions
# Both are NIST selections for post-quantum signatures.

def pqc_sig_keypair(alg="Dilithium3"):
    # to generate post-quantum signature keypair
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not installed")
    
    with oqs.Signature(alg) as sig:
        public_key = sig.generate_keypair()
        secret_key = sig.export_secret_key()
    
    return public_key, secret_key

def pqc_sign(secret_key, message, alg="Dilithium3"):
    # sign message with Dilithium or SPHINCS+
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not installed")
    
    with oqs.Signature(alg, secret_key=secret_key) as sig:
        signature = sig.sign(message)
    
    return signature

def pqc_verify(public_key, message, signature, alg="Dilithium3"):
    # verify post-quantum signature. Returns True/False
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not installed")
    
    with oqs.Signature(alg) as sig:
        return sig.verify(message, signature, public_key)

def pick_sphincs_variant():

    # SPHINCS+ variant that's available in this liboqs build. Different builds have different variants enabled
    if not PQC_AVAILABLE:
        raise RuntimeError("liboqs not installed")
    
    supported = get_supported_sigs()
    
    # try these in order of preference (128f is fastest)
    preferred = [
        "SPHINCS+-SHAKE-128f-simple",
        "SPHINCS+-SHA2-128f-simple",
        "SPHINCS+-SHAKE-192f-simple",
    ]
    
    for alg in preferred:
        if alg in supported:
            return alg
    
    # fallback: just find any SPHINCS+ variant
    for alg in supported:
        if alg.startswith("SPHINCS+"):
            return alg
    
    raise RuntimeError("No SPHINCS+ variant found")

# Quick self-test

if __name__ == "__main__":
    print("Testing cryptographic algorithms...")
    print("=" * 50)
    
    test_msg = b"Hello, this is a test message!"
    
    # AES
    print("\n[AES-GCM]")
    key = aes_generate_key(32)
    nonce, ct = aes_encrypt(test_msg, key)
    pt = aes_decrypt(key, nonce, ct)
    print(f"  encrypt/decrypt: {'OK' if pt == test_msg else 'FAIL'}")
    
    # RSA
    print("\n[RSA-2048]")
    rsa_priv = rsa_generate_keypair(2048)
    rsa_priv_pem = rsa_export_private_pem(rsa_priv)
    rsa_pub_pem = rsa_export_public_pem(rsa_priv)
    
    ct = rsa_encrypt(rsa_pub_pem, test_msg)
    pt = rsa_decrypt(rsa_priv_pem, ct)
    print(f"  encrypt/decrypt: {'OK' if pt == test_msg else 'FAIL'}")
    
    sig = rsa_sign(rsa_priv_pem, test_msg)
    valid = rsa_verify(rsa_pub_pem, test_msg, sig)
    print(f"  sign/verify: {'OK' if valid else 'FAIL'}")
    
    # ECDSA
    print("\n[ECDSA P-256]")
    ec_priv = ecdsa_generate_keypair()
    ec_priv_pem = ecdsa_export_private_pem(ec_priv)
    ec_pub_pem = ecdsa_export_public_pem(ec_priv)
    
    sig = ecdsa_sign(ec_priv_pem, test_msg)
    valid = ecdsa_verify(ec_pub_pem, test_msg, sig)
    print(f"  sign/verify: {'OK' if valid else 'FAIL'}")
    
    # X25519 ECIES
    print("\n[X25519 ECIES]")
    pub, priv = x25519_generate_keypair()
    eph_pub, nonce, ct = ecies_x25519_encrypt(test_msg, pub)
    pt = ecies_x25519_decrypt(eph_pub, priv, nonce, ct)
    print(f"  encrypt/decrypt: {'OK' if pt == test_msg else 'FAIL'}")
    
    # PQC stuff (only if liboqs is installed)
    print(f"\n[Post-Quantum]")
    print(f"  liboqs available: {pqc_available()}")
    
    if pqc_available():
        # Kyber
        print("\n[Kyber-768]")
        pk, sk = pqc_kem_keypair("Kyber768")
        ct, ss1 = pqc_kem_encapsulate(pk, "Kyber768")
        ss2 = pqc_kem_decapsulate(sk, ct, "Kyber768")
        print(f"  encap/decap: {'OK' if ss1 == ss2 else 'FAIL'}")
        print(f"  public key size: {len(pk)} bytes")
        print(f"  ciphertext size: {len(ct)} bytes")
        
        # Dilithium
        print("\n[Dilithium3]")
        pk, sk = pqc_sig_keypair("Dilithium3")
        sig = pqc_sign(sk, test_msg, "Dilithium3")
        valid = pqc_verify(pk, test_msg, sig, "Dilithium3")
        print(f"  sign/verify: {'OK' if valid else 'FAIL'}")
        print(f"  signature size: {len(sig)} bytes")
        
        # SPHINCS+
        print("\n[SPHINCS+]")
        try:
            sphincs_alg = pick_sphincs_variant()
            print(f"  using variant: {sphincs_alg}")
            pk, sk = pqc_sig_keypair(sphincs_alg)
            sig = pqc_sign(sk, test_msg, sphincs_alg)
            valid = pqc_verify(pk, test_msg, sig, sphincs_alg)
            print(f"  sign/verify: {'OK' if valid else 'FAIL'}")
            print(f"  signature size: {len(sig)} bytes")
        except RuntimeError as e:
            print(f"  skipped: {e}")
    
    print("\n" + "=" * 50)
    print("Done!")