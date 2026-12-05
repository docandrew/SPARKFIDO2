--  SPARKFIDO2: a 100% SPARK client for FIDO2 / CTAP2 / CTAPHID authenticators
--  (WebAuthn passkeys and OpenSSH security-key credentials).
--
--  Transport-agnostic and crypto-agnostic: zero C, zero I/O, zero heap
--  allocation, depending only on Interfaces. Callers supply 64-byte USB HID
--  report callbacks (FIDO2.CTAPHID) and FIPS 140-3 cryptographic primitive
--  callbacks (FIDO2.CTAP2).

with Interfaces;

package FIDO2 with
  SPARK_Mode => On
is
   use type Interfaces.Unsigned_8;
   use type Interfaces.Unsigned_16;
   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_64;

   subtype Byte is Interfaces.Unsigned_8;
   subtype U16  is Interfaces.Unsigned_16;
   subtype U32  is Interfaces.Unsigned_32;
   subtype U64  is Interfaces.Unsigned_64;

   type Index is range 0 .. 2 ** 30 - 1;
   type Bytes is array (Index range <>) of Byte;

   subtype Bytes_8  is Bytes (0 .. 7);
   subtype Bytes_16 is Bytes (0 .. 15);
   subtype Bytes_32 is Bytes (0 .. 31);
   subtype Bytes_48 is Bytes (0 .. 47);
   subtype Bytes_64 is Bytes (0 .. 63);

   subtype HID_Report is Bytes (0 .. 63);

   --  FIPS 204 ML-DSA public key and signature byte lengths (RFC 9881).
   ML_DSA_44_Pub_Len : constant := 1312;
   ML_DSA_44_Sig_Len : constant := 2420;
   ML_DSA_65_Pub_Len : constant := 1952;
   ML_DSA_65_Sig_Len : constant := 3309;
   ML_DSA_87_Pub_Len : constant := 2592;
   ML_DSA_87_Sig_Len : constant := 4627;

   Max_ML_DSA_Pub_Len : constant := ML_DSA_87_Pub_Len;
   Max_ML_DSA_Sig_Len : constant := ML_DSA_87_Sig_Len;

   subtype ML_DSA_Pub_Buf is Bytes (0 .. Max_ML_DSA_Pub_Len - 1);

   type Status is
     (Success,
      Transport_Failure,
      Channel_Not_Allocated,
      Timeout,
      Cancelled,
      Keepalive_Limit_Exceeded,
      Invalid_Channel,
      Invalid_Sequence,
      Device_Error,
      Malformed_Response,
      Invalid_CBOR,
      Buffer_Too_Small,
      Crypto_Failure,
      Invalid_Argument,
      Unsupported_Algorithm,
      Unsupported_Operation,
      CTAP2_Invalid_Command,
      CTAP2_Invalid_Parameter,
      CTAP2_Invalid_Length,
      CTAP2_Credential_Excluded,
      CTAP2_Denied,
      CTAP2_Key_Store_Full,
      CTAP2_Unsupported_Option,
      CTAP2_No_Credentials,
      CTAP2_User_Action_Timeout,
      CTAP2_PIN_Invalid,
      CTAP2_PIN_Blocked,
      CTAP2_PIN_Auth_Invalid,
      CTAP2_PIN_Auth_Blocked,
      CTAP2_PIN_Not_Set,
      CTAP2_PIN_Required,
      CTAP2_Error);

   function Map_CTAP2_Status (Code : Byte) return Status
   is (case Code is
          when 16#00# => Success,
          when 16#01# => CTAP2_Invalid_Command,
          when 16#02# => CTAP2_Invalid_Parameter,
          when 16#03# => CTAP2_Invalid_Length,
          when 16#19# => CTAP2_Credential_Excluded,
          when 16#27# => CTAP2_Denied,
          when 16#28# => CTAP2_Key_Store_Full,
          when 16#2B# => CTAP2_Unsupported_Option,
          when 16#2E# => CTAP2_No_Credentials,
          when 16#2F# => CTAP2_User_Action_Timeout,
          when 16#31# => CTAP2_PIN_Invalid,
          when 16#32# => CTAP2_PIN_Blocked,
          when 16#33# => CTAP2_PIN_Auth_Invalid,
          when 16#34# => CTAP2_PIN_Auth_Blocked,
          when 16#35# => CTAP2_PIN_Not_Set,
          when 16#36# => CTAP2_PIN_Required,
          when others => CTAP2_Error);

   --  COSE algorithm identifiers used by FIDO2 / CTAP2 / WebAuthn / OpenSSH.
   --  Includes FIPS 186-5 (Ed25519, ES256, ES384) and FIPS 204 ML-DSA (RFC 9881).
   type COSE_Algorithm is
     (COSE_ES256,
      COSE_EdDSA,
      COSE_ECDH_ES_HKDF_256,
      COSE_ES384,
      COSE_ML_DSA_44,
      COSE_ML_DSA_65,
      COSE_ML_DSA_87,
      COSE_Unknown);

   function COSE_Alg_Code (Alg : COSE_Algorithm) return Integer
   is (case Alg is
          when COSE_ES256            => -7,
          when COSE_EdDSA            => -8,
          when COSE_ECDH_ES_HKDF_256 => -25,
          when COSE_ES384            => -35,
          when COSE_ML_DSA_44        => -48,
          when COSE_ML_DSA_65        => -49,
          when COSE_ML_DSA_87        => -50,
          when COSE_Unknown          => 0);

   function Algorithm_From_Code (Code : Integer) return COSE_Algorithm
   is (case Code is
          when -7     => COSE_ES256,
          when -8     => COSE_EdDSA,
          when -25    => COSE_ECDH_ES_HKDF_256,
          when -35    => COSE_ES384,
          when -48    => COSE_ML_DSA_44,
          when -49    => COSE_ML_DSA_65,
          when -50    => COSE_ML_DSA_87,
          when others => COSE_Unknown);

   function Expected_ML_DSA_Pub_Len (Alg : Integer) return Index
   is (case Alg is
          when -48    => ML_DSA_44_Pub_Len,
          when -49    => ML_DSA_65_Pub_Len,
          when -50    => ML_DSA_87_Pub_Len,
          when others => 0);

   function Expected_ML_DSA_Sig_Len (Alg : Integer) return Index
   is (case Alg is
          when -48    => ML_DSA_44_Sig_Len,
          when -49    => ML_DSA_65_Sig_Len,
          when -50    => ML_DSA_87_Sig_Len,
          when others => 0);

   --  COSE key types and curve identifiers (RFC 8152 / RFC 9053 / RFC 9881).
   COSE_Kty_OKP : constant U32 := 1;
   COSE_Kty_EC2 : constant U32 := 2;
   COSE_Kty_AKP : constant U32 := 7;  --  Algorithm Key Pair (ML-DSA, label -1 = pub)

   COSE_Crv_P256    : constant U32 := 1;
   COSE_Crv_P384    : constant U32 := 2;
   COSE_Crv_Ed25519 : constant U32 := 6;

   type COSE_Key is record
      Key_Type  : U32            := 0;
      Alg       : Integer        := 0;
      Crv       : U32            := 0;
      X         : Bytes_48       := (others => 0);
      Y         : Bytes_48       := (others => 0);
      Coord_Len : Index          := 0;
      Has_Y     : Boolean        := False;
      Pub       : ML_DSA_Pub_Buf := (others => 0);
      Pub_Len   : Index          := 0;
      Valid     : Boolean        := False;
   end record;

   Empty_COSE_Key : constant COSE_Key :=
     (Key_Type  => 0,
      Alg       => 0,
      Crv       => 0,
      X         => (others => 0),
      Y         => (others => 0),
      Coord_Len => 0,
      Has_Y     => False,
      Pub       => (others => 0),
      Pub_Len   => 0,
      Valid     => False);

   function Valid_Ed25519_Key (K : COSE_Key) return Boolean
   is (K.Valid
       and then K.Key_Type = COSE_Kty_OKP
       and then K.Alg = -8
       and then K.Crv = COSE_Crv_Ed25519
       and then K.Coord_Len = 32
       and then not K.Has_Y
       and then K.Pub_Len = 0);

   function Valid_P256_Key (K : COSE_Key) return Boolean
   is (K.Valid
       and then K.Key_Type = COSE_Kty_EC2
       and then (K.Alg = -7 or else K.Alg = -25)
       and then K.Crv = COSE_Crv_P256
       and then K.Coord_Len = 32
       and then K.Has_Y
       and then K.Pub_Len = 0);

   function Valid_P384_Key (K : COSE_Key) return Boolean
   is (K.Valid
       and then K.Key_Type = COSE_Kty_EC2
       and then K.Alg = -35
       and then K.Crv = COSE_Crv_P384
       and then K.Coord_Len = 48
       and then K.Has_Y
       and then K.Pub_Len = 0);

   function Valid_ML_DSA_Key (K : COSE_Key) return Boolean
   is (K.Valid
       and then K.Key_Type = COSE_Kty_AKP
       and then (K.Alg = -48 or else K.Alg = -49 or else K.Alg = -50)
       and then K.Crv = 0
       and then K.Coord_Len = 0
       and then not K.Has_Y
       and then K.Pub_Len = Expected_ML_DSA_Pub_Len (K.Alg)
       and then K.Pub_Len in ML_DSA_44_Pub_Len .. Max_ML_DSA_Pub_Len);

   function Valid_COSE_Key (K : COSE_Key) return Boolean
   is (Valid_Ed25519_Key (K)
       or else Valid_P256_Key (K)
       or else Valid_P384_Key (K)
       or else Valid_ML_DSA_Key (K));

   --  Big-endian integer encoding / decoding helpers.

   function Read_BE16 (Buf : Bytes; Off : Index) return U16
   is (Interfaces.Shift_Left (U16 (Buf (Off)), 8) or U16 (Buf (Off + 1)))
   with
     Pre => Buf'Length >= 2
            and then Off >= Buf'First
            and then Off <= Buf'Last
            and then Buf'Last - Off >= 1;

   function Read_BE32 (Buf : Bytes; Off : Index) return U32
   is (Interfaces.Shift_Left (U32 (Buf (Off)), 24)
       or Interfaces.Shift_Left (U32 (Buf (Off + 1)), 16)
       or Interfaces.Shift_Left (U32 (Buf (Off + 2)), 8)
       or U32 (Buf (Off + 3)))
   with
     Pre => Buf'Length >= 4
            and then Off >= Buf'First
            and then Off <= Buf'Last
            and then Buf'Last - Off >= 3;

   function Read_BE64 (Buf : Bytes; Off : Index) return U64
   is (Interfaces.Shift_Left (U64 (Buf (Off)), 56)
       or Interfaces.Shift_Left (U64 (Buf (Off + 1)), 48)
       or Interfaces.Shift_Left (U64 (Buf (Off + 2)), 40)
       or Interfaces.Shift_Left (U64 (Buf (Off + 3)), 32)
       or Interfaces.Shift_Left (U64 (Buf (Off + 4)), 24)
       or Interfaces.Shift_Left (U64 (Buf (Off + 5)), 16)
       or Interfaces.Shift_Left (U64 (Buf (Off + 6)), 8)
       or U64 (Buf (Off + 7)))
   with
     Pre => Buf'Length >= 8
            and then Off >= Buf'First
            and then Off <= Buf'Last
            and then Buf'Last - Off >= 7;

   procedure Write_BE16 (Buf : in out Bytes; Off : Index; Val : U16)
   with
     Pre  => Buf'Length >= 2
             and then Off >= Buf'First
             and then Off <= Buf'Last
             and then Buf'Last - Off >= 1,
     Post => Read_BE16 (Buf, Off) = Val
             and then (for all I in Buf'Range =>
                         (if I < Off or else I > Off + 1 then Buf (I) = Buf'Old (I)));

   procedure Write_BE32 (Buf : in out Bytes; Off : Index; Val : U32)
   with
     Pre  => Buf'Length >= 4
             and then Off >= Buf'First
             and then Off <= Buf'Last
             and then Buf'Last - Off >= 3,
     Post => Read_BE32 (Buf, Off) = Val
             and then (for all I in Buf'Range =>
                         (if I < Off or else I > Off + 3 then Buf (I) = Buf'Old (I)));

   procedure Write_BE64 (Buf : in out Bytes; Off : Index; Val : U64)
   with
     Pre  => Buf'Length >= 8
             and then Off >= Buf'First
             and then Off <= Buf'Last
             and then Buf'Last - Off >= 7,
     Post => Read_BE64 (Buf, Off) = Val
             and then (for all I in Buf'Range =>
                         (if I < Off or else I > Off + 7 then Buf (I) = Buf'Old (I)));

   --  Zeroize sensitive buffers (PINs, shared secrets, PIN tokens).
   --  Inspection_Point keeps the zeroing store from being eliminated.
   procedure Scrub (Buf : in out Bytes)
   with
     Post => (for all I in Buf'Range => Buf (I) = 0);

   --  Constant-time equality comparison for cryptographic tags / nonces.
   function Constant_Time_Equal (A, B : Bytes) return Boolean
   with
     Pre  => A'Length = B'Length,
     Post => Constant_Time_Equal'Result =
               (for all K in Index range 0 .. A'Length - 1 =>
                  A (A'First + K) = B (B'First + K));

   --  General byte-slice equality.
   function Bytes_Equal (A, B : Bytes) return Boolean
   with
     Post => Bytes_Equal'Result =
               (A'Length = B'Length
                and then (for all K in Index range 0 .. A'Length - 1 =>
                            A (A'First + K) = B (B'First + K)));

   --  Compare a byte slice at Buf (Off .. Off + S'Length - 1) against an ASCII string.
   function Matches_ASCII_At (Buf : Bytes; Off : Index; S : String) return Boolean
   is (S'Length <= Natural (Index'Last)
       and then Off >= Buf'First
       and then (if S'Length > 0 then
                   Buf'Length > 0
                   and then Off <= Buf'Last
                   and then Buf'Last - Off >= Index (S'Length) - 1
                   and then (for all I in Index range Off .. Off + Index (S'Length) - 1 =>
                               Buf (I) =
                                 Byte (Character'Pos (S (S'First + Natural (I - Off)))))))
   with
     Pre => S'Length <= Natural (Index'Last);

   --  Compare a whole byte slice against an ASCII string literal.
   function Matches_ASCII (Buf : Bytes; S : String) return Boolean
   is (Buf'Length = S'Length
       and then (if S'Length > 0 then Matches_ASCII_At (Buf, Buf'First, S)))
   with
     Pre => S'Length <= Natural (Index'Last);

   --  Copy an ASCII string into Buf starting at Off, preserving all other bytes.
   procedure Copy_ASCII_At (S : String; Buf : in out Bytes; Off : Index)
   with
     Pre  => S'Length <= Natural (Index'Last)
             and then Off >= Buf'First
             and then (if S'Length > 0 then
                         Buf'Length > 0
                         and then Off <= Buf'Last
                         and then Buf'Last - Off >= Index (S'Length) - 1),
     Post => Matches_ASCII_At (Buf, Off, S)
             and then (for all I in Buf'Range =>
                         (if I < Off or else I >= Off + Index (S'Length) then
                            Buf (I) = Buf'Old (I)));

   --  Copy an ASCII string into a byte slice of identical length.
   procedure Copy_ASCII (S : String; Buf : out Bytes)
   with
     Pre  => S'Length <= Natural (Index'Last) and then Buf'Length = S'Length,
     Post => Matches_ASCII (Buf, S);

end FIDO2;
