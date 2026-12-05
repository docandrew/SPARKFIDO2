--  Real NIST FIPS 186-5 P-256 (secp256r1) Keygen and ECDH for third-party
--  CTAP2 interoperability testing (using Ada 2022 Big_Integers).
--  Test-only (not part of SPARK src/).

with FIDO2;

package Test_P256 is
   use FIDO2;

   procedure Keygen
     (Priv  : out Bytes_32;
      Pub_X : out Bytes_32;
      Pub_Y : out Bytes_32;
      OK    : out Boolean);

   procedure ECDH
     (Priv     : in  Bytes_32;
      Peer_X   : in  Bytes_32;
      Peer_Y   : in  Bytes_32;
      Shared_X : out Bytes_32;
      OK       : out Boolean);

   procedure Self_Test;

end Test_P256;
