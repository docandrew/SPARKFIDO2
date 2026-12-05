--  Pure-Ada FIPS 140-3 test crypto primitives (SHA-256, HMAC-SHA-256,
--  HKDF-SHA-256, AES-256-CBC, deterministic commutative mock P-256 ECDH)
--  for self-contained SparkFIDO2 unit and mock-authenticator tests.

with FIDO2;
with FIDO2.CTAP2;

package Test_Crypto is
   use FIDO2;

   procedure SHA256
     (Data   : in  Bytes;
      Digest : out Bytes_32;
      OK     : out Boolean);

   procedure HMAC_SHA256
     (Key  : in  Bytes;
      Data : in  Bytes;
      Tag  : out Bytes_32;
      OK   : out Boolean);

   procedure HKDF_SHA256
     (Salt    : in  Bytes;
      IKM     : in  Bytes;
      Info    : in  Bytes;
      Out_Key : out Bytes_32;
      OK      : out Boolean);

   procedure AES_256_CBC_Encrypt
     (Key        : in  Bytes_32;
      IV         : in  Bytes_16;
      Plaintext  : in  Bytes;
      Ciphertext : out Bytes;
      OK         : out Boolean);

   procedure AES_256_CBC_Decrypt
     (Key        : in  Bytes_32;
      IV         : in  Bytes_16;
      Ciphertext : in  Bytes;
      Plaintext  : out Bytes;
      OK         : out Boolean);

   procedure P256_Keygen
     (Priv  : out Bytes_32;
      Pub_X : out Bytes_32;
      Pub_Y : out Bytes_32;
      OK    : out Boolean);

   procedure P256_ECDH
     (Priv     : in  Bytes_32;
      Peer_X   : in  Bytes_32;
      Peer_Y   : in  Bytes_32;
      Shared_X : out Bytes_32;
      OK       : out Boolean);

   procedure Random_Bytes
     (Buf : out Bytes;
      OK  : out Boolean);

   --  Deterministic keypair derivation helper for the mock authenticator.
   procedure Mock_Derive_Public
     (Priv  : in  Bytes_32;
      Pub_X : out Bytes_32;
      Pub_Y : out Bytes_32);

   function Make_Ops return CTAP2.Crypto_Ops;

   --  Run NIST / RFC self-tests on SHA-256, HMAC-SHA-256, HKDF-SHA-256, AES-256-CBC.
   procedure Self_Test;

end Test_Crypto;
