--  FIDO2.Auth_Data: Proved parser for CTAP2 / WebAuthn authenticatorData
--  (WebAuthn §6.1) and CBOR COSE_Key encoding/decoding for:
--    - OKP / Ed25519 (alg -8, crv 6, 32-byte x)
--    - EC2 / P-256 (alg -7 ES256 or -25 ECDH-ES+HKDF-256, crv 1, 32-byte x/y)
--    - EC2 / P-384 (alg -35 ES384, crv 2, 48-byte x/y)
--    - AKP / FIPS 204 ML-DSA-44 (-48), ML-DSA-65 (-49), ML-DSA-87 (-50)
--      per RFC 9881 (kty 7, exact-length raw public key in label -1)
--
--  Proved Gold-level properties:
--    - Exact 32-byte rpIdHash, bit-exact flags decoding (UP, UV, BE, BS,
--      AT, ED), and big-endian 32-bit signCount extraction.
--    - Exact attested credential data extraction (16-byte AAGUID, length-
--      checked credential ID, and well-formed COSE public key).
--    - Strict trailing-byte rejection when ED is clear, and exact CBOR
--      extension map validation & bounds when ED is set.

with FIDO2.CBOR;

package FIDO2.Auth_Data with
  SPARK_Mode => On
is
   Min_Auth_Data_Len : constant := 37;   --  rpIdHash(32) || flags(1) || signCount(4)
   Max_Cred_ID_Len   : constant := 256;

   Flag_UP : constant Byte := 16#01#;
   Flag_UV : constant Byte := 16#04#;
   Flag_BE : constant Byte := 16#08#;
   Flag_BS : constant Byte := 16#10#;
   Flag_AT : constant Byte := 16#40#;
   Flag_ED : constant Byte := 16#80#;

   type Auth_Flags is record
      Raw        : Byte    := 0;
      UP         : Boolean := False;
      UV         : Boolean := False;
      BE         : Boolean := False;
      BS         : Boolean := False;
      AT_Present : Boolean := False;
      ED_Present : Boolean := False;
   end record;

   function Decode_Flags (B : Byte) return Auth_Flags
   is ((Raw        => B,
        UP         => (B and Flag_UP) /= 0,
        UV         => (B and Flag_UV) /= 0,
        BE         => (B and Flag_BE) /= 0,
        BS         => (B and Flag_BS) /= 0,
        AT_Present => (B and Flag_AT) /= 0,
        ED_Present => (B and Flag_ED) /= 0));

   subtype Cred_ID_Buf is Bytes (0 .. Max_Cred_ID_Len - 1);

   type Auth_Data_Info is record
      RP_ID_Hash   : Bytes_32    := (others => 0);
      Flags        : Auth_Flags;
      Sign_Count   : U32         := 0;
      Has_Attested : Boolean     := False;
      AAGUID       : Bytes_16    := (others => 0);
      Cred_ID      : Cred_ID_Buf := (others => 0);
      Cred_ID_Len  : Index       := 0;
      Public_Key   : COSE_Key    := Empty_COSE_Key;
      Has_Ext      : Boolean     := False;
      Ext_Offset   : Index       := 0;
      Ext_Len      : Index       := 0;
      Valid        : Boolean     := False;
   end record;

   Empty_Auth_Data : constant Auth_Data_Info :=
     (RP_ID_Hash   => (others => 0),
      Flags        => (Raw => 0, others => False),
      Sign_Count   => 0,
      Has_Attested => False,
      AAGUID       => (others => 0),
      Cred_ID      => (others => 0),
      Cred_ID_Len  => 0,
      Public_Key   => Empty_COSE_Key,
      Has_Ext      => False,
      Ext_Offset   => 0,
      Ext_Len      => 0,
      Valid        => False);

   --  Decode a canonical CBOR COSE_Key (Ed25519 -8, ES256 -7, ECDH-ES+HKDF-256 -25,
   --  ES384 -35, or FIPS 204 ML-DSA-44/65/87 -48/-49/-50) starting at Buf (Pos).
   procedure Decode_COSE_Key
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Key   :    out COSE_Key;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then (if OK then
                         Pos > Pos'Old and then Valid_COSE_Key (Key)
                       else
                         Pos = Pos'Old and then not Key.Valid);

   --  Encode a canonical CTAP2 COSE EC2 P-256 public key map in strict
   --  CTAP2 canonical CBOR key order: {1: 2, 3: Alg, -1: 1, -2: X, -3: Y}.
   procedure Encode_COSE_P256_Key
     (Buf : in out Bytes;
      Pos : in out Index;
      Alg : in     Integer;
      X   : in     Bytes_32;
      Y   : in     Bytes_32;
      OK  :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length)
             and then (Alg = -7 or else Alg = -25),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then CBOR.Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then Pos > Pos'Old else Pos = Pos'Old);

   --  Encode a canonical COSE EC2 P-384 (ES384, alg -35) public key map:
   --  {1: 2, 3: -35, -1: 2, -2: X[48], -3: Y[48]}.
   procedure Encode_COSE_P384_Key
     (Buf : in out Bytes;
      Pos : in out Index;
      X   : in     Bytes_48;
      Y   : in     Bytes_48;
      OK  :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then CBOR.Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then Pos > Pos'Old else Pos = Pos'Old);

   --  Encode a canonical COSE AKP (RFC 9881, kty 7) FIPS 204 ML-DSA public key:
   --  {1: 7, 3: Alg, -1: Pub} where Alg in -50 .. -48 and Pub'Length matches FIPS 204.
   procedure Encode_COSE_AKP_Key
     (Buf : in out Bytes;
      Pos : in out Index;
      Alg : in     Integer;
      Pub : in     Bytes;
      OK  :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length)
             and then (Alg = -48 or else Alg = -49 or else Alg = -50)
             and then Pub'Length = Natural (Expected_ML_DSA_Pub_Len (Alg)),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then CBOR.Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then Pos > Pos'Old else Pos = Pos'Old);

   --  In-place parser for authenticatorData embedded at Buf (Off .. Off + Len - 1).
   --  Info.Ext_Offset is relative to Off (0 .. Len).
   procedure Parse_At
     (Buf  : in  Bytes;
      Off  : in  Index;
      Len  : in  Index;
      Info : out Auth_Data_Info;
      OK   : out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Off <= Index (Buf'Length)
             and then Len <= Index (Buf'Length) - Off,
     Post => (if OK then
                Info.Valid
                and then Len >= Min_Auth_Data_Len
                and then Info.RP_ID_Hash = Buf (Off .. Off + 31)
                and then Info.Flags = Decode_Flags (Buf (Off + 32))
                and then Info.Sign_Count = Read_BE32 (Buf, Off + 33)
                and then Info.Has_Attested = Info.Flags.AT_Present
                and then Info.Has_Ext = Info.Flags.ED_Present
                and then (if Info.Has_Attested then
                            Len >= 55
                            and then Info.AAGUID = Buf (Off + 37 .. Off + 52)
                            and then Info.Cred_ID_Len = Index (Read_BE16 (Buf, Off + 53))
                            and then Info.Cred_ID_Len <= Max_Cred_ID_Len
                            and then 55 + Info.Cred_ID_Len <= Len
                            and then (for all K in Index range 0 .. Info.Cred_ID_Len - 1 =>
                                        Info.Cred_ID (K) = Buf (Off + 55 + K))
                            and then Valid_COSE_Key (Info.Public_Key)
                          else
                            Info.Cred_ID_Len = 0)
                and then (if Info.Has_Ext then
                            Info.Ext_Offset <= Len
                            and then Info.Ext_Len > 0
                            and then Info.Ext_Offset + Info.Ext_Len = Len
                          else
                            Info.Ext_Len = 0)
              else
                not Info.Valid
                and then Info.Cred_ID_Len = 0
                and then Info.Ext_Len = 0);

   --  Parse a complete CTAP2 / WebAuthn authenticatorData byte string.
   procedure Parse
     (Data : in  Bytes;
      Info : out Auth_Data_Info;
      OK   : out Boolean)
   with
     Pre  => Data'First = 0
             and then Data'Length <= Natural (Index'Last),
     Post => (if OK then
                Info.Valid
                and then Data'Length >= Min_Auth_Data_Len
                and then Info.RP_ID_Hash = Data (0 .. 31)
                and then Info.Flags = Decode_Flags (Data (32))
                and then Info.Sign_Count = Read_BE32 (Data, 33)
                and then Info.Has_Attested = Info.Flags.AT_Present
                and then Info.Has_Ext = Info.Flags.ED_Present
                and then (if Info.Has_Attested then
                            Data'Length >= 55
                            and then Info.AAGUID = Data (37 .. 52)
                            and then Info.Cred_ID_Len = Index (Read_BE16 (Data, 53))
                            and then Info.Cred_ID_Len <= Max_Cred_ID_Len
                            and then 55 + Info.Cred_ID_Len <= Index (Data'Length)
                            and then (for all K in Index range 0 .. Info.Cred_ID_Len - 1 =>
                                        Info.Cred_ID (K) = Data (55 + K))
                            and then Valid_COSE_Key (Info.Public_Key)
                          else
                            Info.Cred_ID_Len = 0)
                and then (if Info.Has_Ext then
                            Info.Ext_Offset <= Index (Data'Length)
                            and then Info.Ext_Len > 0
                            and then Info.Ext_Offset + Info.Ext_Len = Index (Data'Length)
                          else
                            Info.Ext_Len = 0)
              else
                not Info.Valid
                and then Info.Cred_ID_Len = 0
                and then Info.Ext_Len = 0);

end FIDO2.Auth_Data;
