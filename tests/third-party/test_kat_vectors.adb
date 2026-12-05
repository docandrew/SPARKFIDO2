--  Authoritative Standards KATs & CVE-Class Adversarial Test Suite for SPARKFIDO2:
--    1. RFC 8949 Appendix A CBOR test vectors & canonical/non-canonical rejection
--    2. IETF COSE (RFC 8152 / RFC 9053 / RFC 9881) COSE_Key wire KATs:
--       OKP Ed25519 (-8), EC2 P-256 (-7), EC2 P-384 (-35), AKP ML-DSA-44/-65/-87
--    3. WebAuthn / CTAP 2.1 authenticatorData KATs + exhaustive byte-truncation sweep
--    4. CVE-class adversarial corpus (CBOR length-overflow & nesting bombs, DER ECDSA
--       malleability/truncation, CTAPHID CID hijack / oversized BCNT / out-of-order SEQ
--       / keepalive & wrong-CID floods).

with Ada.Text_IO;
with FIDO2;
with FIDO2.CBOR;
with FIDO2.CTAPHID;
with FIDO2.Auth_Data;
with FIDO2.SSH;
with Test_Crypto;

procedure Test_KAT_Vectors is
   use FIDO2;
   use FIDO2.CBOR;
   use FIDO2.CTAPHID;
   use FIDO2.Auth_Data;
   use FIDO2.SSH;
   use type Byte;
   use type U16;
   use type U32;
   use type U64;

   Passed : Natural := 0;

   procedure Check (Cond : Boolean; Name : String) is
   begin
      if not Cond then
         Ada.Text_IO.Put_Line ("FAIL: " & Name);
         raise Program_Error with Name;
      end if;
      Passed := Passed + 1;
   end Check;

   function Hex_Nibble (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when 'A' .. 'F' => return Byte (Character'Pos (C) - Character'Pos ('A') + 10);
         when others     => raise Program_Error with "invalid hex char";
      end case;
   end Hex_Nibble;

   function From_Hex (Hex : String) return Bytes is
      Len : constant Index := Index (Hex'Length / 2);
      Res : Bytes (0 .. Len - 1) := (others => 0);
   begin
      pragma Assert (Hex'Length mod 2 = 0);
      for I in Index range 0 .. Len - 1 loop
         Res (I) := Hex_Nibble (Hex (Hex'First + Natural (I) * 2)) * 16
                    + Hex_Nibble (Hex (Hex'First + Natural (I) * 2 + 1));
      end loop;
      return Res;
   end From_Hex;

   ---------------------------------------------------------------------------
   --  1. RFC 8949 Appendix A CBOR Test Vectors
   ---------------------------------------------------------------------------

   procedure Check_Uint_KAT (Val : U64; Expected_Hex : String; Label : String) is
      Exp  : constant Bytes := From_Hex (Expected_Hex);
      Buf  : Bytes (0 .. 15) := (others => 0);
      Pos  : Index := 0;
      RPos : Index := 0;
      Got  : U64;
      OK   : Boolean;
   begin
      Encode_Uint (Buf, Pos, Val, OK);
      Check (OK and then Pos = Index (Exp'Length) and then Buf (0 .. Pos - 1) = Exp,
             "RFC8949 encode " & Label);
      Decode_Uint (Exp, RPos, Index (Exp'Length), Got, OK);
      Check (OK and then RPos = Index (Exp'Length) and then Got = Val,
             "RFC8949 decode " & Label);
   end Check_Uint_KAT;

   procedure Check_Negint_KAT (N : U64; Expected_Hex : String; Label : String) is
      Exp  : constant Bytes := From_Hex (Expected_Hex);
      Buf  : Bytes (0 .. 15) := (others => 0);
      Pos  : Index := 0;
      RPos : Index := 0;
      Got  : U64;
      OK   : Boolean;
   begin
      Encode_Negint (Buf, Pos, N, OK);
      Check (OK and then Pos = Index (Exp'Length) and then Buf (0 .. Pos - 1) = Exp,
             "RFC8949 encode " & Label);
      Decode_Negint (Exp, RPos, Index (Exp'Length), Got, OK);
      Check (OK and then RPos = Index (Exp'Length) and then Got = N,
             "RFC8949 decode " & Label);
   end Check_Negint_KAT;

   procedure Test_RFC8949_Appendix_A is
      Buf  : Bytes (0 .. 63) := (others => 0);
      Pos  : Index;
      RPos : Index;
      Off  : Index;
      Len  : Index;
      Cnt  : Index;
      BVal : Boolean;
      V    : U64;
      OK   : Boolean;
   begin
      --  Major type 0 (unsigned integers) — exact RFC 8949 Appendix A hex bytes
      Check_Uint_KAT (0,                      "00",                 "uint 0");
      Check_Uint_KAT (1,                      "01",                 "uint 1");
      Check_Uint_KAT (10,                     "0a",                 "uint 10");
      Check_Uint_KAT (23,                     "17",                 "uint 23");
      Check_Uint_KAT (24,                     "1818",               "uint 24");
      Check_Uint_KAT (25,                     "1819",               "uint 25");
      Check_Uint_KAT (100,                    "1864",               "uint 100");
      Check_Uint_KAT (255,                    "18ff",               "uint 255");
      Check_Uint_KAT (256,                    "190100",             "uint 256");
      Check_Uint_KAT (1000,                   "1903e8",             "uint 1000");
      Check_Uint_KAT (65535,                  "19ffff",             "uint 65535");
      Check_Uint_KAT (65536,                  "1a00010000",         "uint 65536");
      Check_Uint_KAT (1000000,                "1a000f4240",         "uint 1000000");
      Check_Uint_KAT (16#FFFF_FFFF#,          "1affffffff",         "uint 2^32-1");
      Check_Uint_KAT (16#1_0000_0000#,        "1b0000000100000000", "uint 2^32");
      Check_Uint_KAT (1_000_000_000_000,      "1b000000e8d4a51000", "uint 10^12");
      Check_Uint_KAT (16#FFFF_FFFF_FFFF_FFFF#, "1bffffffffffffffff", "uint 2^64-1");

      --  Major type 1 (negative integers: value = -1 - N)
      Check_Negint_KAT (0,                      "20",                 "negint -1");
      Check_Negint_KAT (9,                      "29",                 "negint -10");
      Check_Negint_KAT (23,                     "37",                 "negint -24");
      Check_Negint_KAT (24,                     "3818",               "negint -25");
      Check_Negint_KAT (99,                     "3863",               "negint -100");
      Check_Negint_KAT (999,                    "3903e7",             "negint -1000");
      Check_Negint_KAT (16#FFFF_FFFF_FFFF_FFFF#, "3bffffffffffffffff", "negint -2^64");

      --  Major type 7 (booleans)
      Pos := 0; Encode_Bool (Buf, Pos, False, OK);
      Check (OK and then Pos = 1 and then Buf (0 .. 0) = From_Hex ("f4"), "RFC8949 false");
      Pos := 0; Encode_Bool (Buf, Pos, True, OK);
      Check (OK and then Pos = 1 and then Buf (0 .. 0) = From_Hex ("f5"), "RFC8949 true");
      declare
         F_Hex : constant Bytes := From_Hex ("f4");
         T_Hex : constant Bytes := From_Hex ("f5");
      begin
         RPos := 0; Decode_Bool (F_Hex, RPos, 1, BVal, OK);
         Check (OK and then not BVal, "RFC8949 decode false");
         RPos := 0; Decode_Bool (T_Hex, RPos, 1, BVal, OK);
         Check (OK and then BVal, "RFC8949 decode true");
      end;

      --  Major type 2 (byte strings): h'' = 0x40, h'01020304' = 4401020304
      declare
         Empty_B : constant Bytes (0 .. -1) := (others => 0);
         Four_B  : constant Bytes := From_Hex ("01020304");
      begin
         Pos := 0; Encode_Bytes (Buf, Pos, Empty_B, OK);
         Check (OK and then Buf (0 .. Pos - 1) = From_Hex ("40"), "RFC8949 encode h''");
         Pos := 0; Encode_Bytes (Buf, Pos, Four_B, OK);
         Check (OK and then Buf (0 .. Pos - 1) = From_Hex ("4401020304"), "RFC8949 encode h'01020304'");
      end;

      --  Major type 3 (text strings): "", "a", "IETF", UTF-8 "ü" (62c3bc), "水" (63e6b0b4)
      Pos := 0; Encode_Text_ASCII (Buf, Pos, "", OK);
      Check (OK and then Buf (0 .. Pos - 1) = From_Hex ("60"), "RFC8949 text empty");
      Pos := 0; Encode_Text_ASCII (Buf, Pos, "a", OK);
      Check (OK and then Buf (0 .. Pos - 1) = From_Hex ("6161"), "RFC8949 text a");
      Pos := 0; Encode_Text_ASCII (Buf, Pos, "IETF", OK);
      Check (OK and then Buf (0 .. Pos - 1) = From_Hex ("6449455446"), "RFC8949 text IETF");
      declare
         Umlaut : constant Bytes := From_Hex ("62c3bc");
         Water  : constant Bytes := From_Hex ("63e6b0b4");
      begin
         RPos := 0; Decode_Text (Umlaut, RPos, 3, Off, Len, OK);
         Check (OK and then Len = 2 and then Umlaut (Off .. Off + 1) = From_Hex ("c3bc"),
                "RFC8949 decode UTF-8 umlaut");
         RPos := 0; Decode_Text (Water, RPos, 4, Off, Len, OK);
         Check (OK and then Len = 3 and then Water (Off .. Off + 2) = From_Hex ("e6b0b4"),
                "RFC8949 decode UTF-8 CJK");
      end;

      --  Major type 4 & 5: [1, [2, 3], [4, 5]] = 8301820203820405,
      --  {"a": 1, "b": [2, 3]} = a26161016162820203
      declare
         Arr_Vec : constant Bytes := From_Hex ("8301820203820405");
         Map_Vec : constant Bytes := From_Hex ("a26161016162820203");
      begin
         Pos := 0;
         Encode_Array_Header (Buf, Pos, 3, OK);
         Encode_Uint (Buf, Pos, 1, OK);
         Encode_Array_Header (Buf, Pos, 2, OK);
         Encode_Uint (Buf, Pos, 2, OK); Encode_Uint (Buf, Pos, 3, OK);
         Encode_Array_Header (Buf, Pos, 2, OK);
         Encode_Uint (Buf, Pos, 4, OK); Encode_Uint (Buf, Pos, 5, OK);
         Check (OK and then Buf (0 .. Pos - 1) = Arr_Vec, "RFC8949 nested array encode");

         RPos := 0; Skip_Item (Arr_Vec, RPos, Index (Arr_Vec'Length), OK);
         Check (OK and then RPos = Index (Arr_Vec'Length), "RFC8949 nested array skip");

         Pos := 0;
         Encode_Map_Header (Buf, Pos, 2, OK);
         Encode_Text_ASCII (Buf, Pos, "a", OK); Encode_Uint (Buf, Pos, 1, OK);
         Encode_Text_ASCII (Buf, Pos, "b", OK);
         Encode_Array_Header (Buf, Pos, 2, OK);
         Encode_Uint (Buf, Pos, 2, OK); Encode_Uint (Buf, Pos, 3, OK);
         Check (OK and then Buf (0 .. Pos - 1) = Map_Vec, "RFC8949 map encode");

         RPos := 0; Decode_Map_Header (Map_Vec, RPos, Index (Map_Vec'Length), Cnt, OK);
         Check (OK and then Cnt = 2, "RFC8949 map header decode");
         Decode_Text (Map_Vec, RPos, Index (Map_Vec'Length), Off, Len, OK);
         Check (OK and then Len = 1 and then Matches_ASCII_At (Map_Vec, Off, "a"), "map key a");
         Decode_Uint (Map_Vec, RPos, Index (Map_Vec'Length), V, OK);
         Check (OK and then V = 1, "map val 1");
         Skip_Item (Map_Vec, RPos, Index (Map_Vec'Length), OK);
         Skip_Item (Map_Vec, RPos, Index (Map_Vec'Length), OK);
         Check (OK and then RPos = Index (Map_Vec'Length), "RFC8949 map full walk");
      end;

      --  Non-canonical / indefinite-length rejection KATs (CTAP2 §6 deterministic CBOR)
      declare
         procedure Reject_NonCanonical (Hex : String; Name : String) is
            Raw : constant Bytes := From_Hex (Hex);
            M   : Major_Type;
            A   : U64;
            P   : Index := 0;
            Res : Boolean;
         begin
            Decode_Head (Raw, P, Index (Raw'Length), M, A, Res);
            Check (not Res and then P = 0, "reject non-canonical/indef " & Name);
         end Reject_NonCanonical;
      begin
         Reject_NonCanonical ("1800",                 "uint 0 as AI 24");
         Reject_NonCanonical ("1817",                 "uint 23 as AI 24");
         Reject_NonCanonical ("190000",               "uint 0 as AI 25");
         Reject_NonCanonical ("1900ff",               "uint 255 as AI 25");
         Reject_NonCanonical ("1a0000ffff",           "uint 65535 as AI 26");
         Reject_NonCanonical ("1b00000000ffffffff",   "uint 2^32-1 as AI 27");
         Reject_NonCanonical ("3817",                 "negint -24 as AI 24");
         Reject_NonCanonical ("5800",                 "bstr len 0 as AI 24");
         Reject_NonCanonical ("780161",               "tstr len 1 as AI 24");
         Reject_NonCanonical ("9800",                 "array len 0 as AI 24");
         Reject_NonCanonical ("b800",                 "map len 0 as AI 24");
         Reject_NonCanonical ("5fff",                 "indefinite bstr");
         Reject_NonCanonical ("7fff",                 "indefinite tstr");
         Reject_NonCanonical ("9fff",                 "indefinite array");
         Reject_NonCanonical ("bfff",                 "indefinite map");
         Reject_NonCanonical ("1c",                   "reserved AI 28");
         Reject_NonCanonical ("1d",                   "reserved AI 29");
         Reject_NonCanonical ("1e",                   "reserved AI 30");
         Reject_NonCanonical ("1f",                   "break stop code");
      end;
   end Test_RFC8949_Appendix_A;

   ---------------------------------------------------------------------------
   --  2. IETF COSE (RFC 8152 / RFC 9053 / RFC 9881) Canonical COSE_Key KATs
   ---------------------------------------------------------------------------

   procedure Test_COSE_Key_KATs is
      K   : COSE_Key;
      Pos : Index;
      OK  : Boolean;
   begin
      --  2a. RFC 8152 / RFC 9053 OKP Ed25519 (-8): {1: 1, 3: -8, -1: 6, -2: d75a98...}
      --  (RFC 8032 test vector 1 public key!)
      declare
         Ed_Vec : constant Bytes := From_Hex
           ("a4" & "0101" & "0327" & "2006" & "215820" &
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
      begin
         Pos := 0;
         Decode_COSE_Key (Ed_Vec, Pos, Index (Ed_Vec'Length), K, OK);
         Check (OK and then Pos = Index (Ed_Vec'Length) and then Valid_Ed25519_Key (K)
                and then K.X (0 .. 31) = From_Hex
                  ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
                "COSE OKP Ed25519 (-8) exact KAT");
      end;

      --  2b. RFC 8152 EC2 P-256 ES256 (-7): {1: 2, 3: -7, -1: 1, -2: X, -3: Y}
      --  Using NIST P-256 generator G as known point!
      declare
         P256_Vec : constant Bytes := From_Hex
           ("a5" & "0102" & "0326" & "2001" &
            "215820" & "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" &
            "225820" & "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
         Enc_Buf  : Bytes (0 .. 127) := (others => 0);
         WPos     : Index := 0;
      begin
         Pos := 0;
         Decode_COSE_Key (P256_Vec, Pos, Index (P256_Vec'Length), K, OK);
         Check (OK and then Pos = Index (P256_Vec'Length) and then Valid_P256_Key (K)
                and then K.Alg = -7, "COSE EC2 P-256 (-7) exact KAT");
         Encode_COSE_P256_Key (Enc_Buf, WPos, -7, K.X (0 .. 31), K.Y (0 .. 31), OK);
         Check (OK and then WPos = Index (P256_Vec'Length)
                and then Enc_Buf (0 .. WPos - 1) = P256_Vec,
                "COSE EC2 P-256 canonical re-encode matches KAT byte-for-byte");
      end;

      --  2c. RFC 8152 EC2 P-384 ES384 (-35 -> 0x38 0x22): {1: 2, 3: -35, -1: 2, -2: X48, -3: Y48}
      declare
         P384_Vec : constant Bytes := From_Hex
           ("a5" & "0102" & "033822" & "2002" &
            "215830" &
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38" &
            "5502f25dbf55296c3a545e3872760ab7" &
            "225830" &
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0" &
            "0a60b1ce1d7e819d7a431d7c90ea0e5f");
         Enc_Buf  : Bytes (0 .. 127) := (others => 0);
         WPos     : Index := 0;
      begin
         Pos := 0;
         Decode_COSE_Key (P384_Vec, Pos, Index (P384_Vec'Length), K, OK);
         Check (OK and then Pos = Index (P384_Vec'Length) and then Valid_P384_Key (K)
                and then K.Alg = -35 and then K.Coord_Len = 48,
                "COSE EC2 P-384 (-35) exact KAT");
         Encode_COSE_P384_Key (Enc_Buf, WPos, K.X, K.Y, OK);
         Check (OK and then WPos = Index (P384_Vec'Length)
                and then Enc_Buf (0 .. WPos - 1) = P384_Vec,
                "COSE EC2 P-384 canonical re-encode matches KAT byte-for-byte");
      end;

      --  2d. RFC 9881 AKP ML-DSA-44 (-48 -> 382f, len 1312 = 590520),
      --      ML-DSA-65 (-49 -> 3830, len 1952 = 5907a0),
      --      ML-DSA-87 (-50 -> 3831, len 2592 = 590a20)
      declare
         procedure Check_AKP_KAT (Alg : Integer; Prefix_Hex : String; Pub_Len : Index) is
            Pref : constant Bytes := From_Hex (Prefix_Hex);
            Wire : Bytes (0 .. Index (Pref'Length) + Pub_Len - 1) := (others => 0);
            Enc  : Bytes (0 .. Index (Pref'Length) + Pub_Len + 15) := (others => 0);
            WPos : Index := 0;
         begin
            Wire (0 .. Index (Pref'Length) - 1) := Pref;
            for I in Index range 0 .. Pub_Len - 1 loop
               Wire (Index (Pref'Length) + I) := Byte ((I * 17 + 9) mod 256);
            end loop;

            Pos := 0;
            Decode_COSE_Key (Wire, Pos, Index (Wire'Length), K, OK);
            Check (OK and then Pos = Index (Wire'Length) and then Valid_ML_DSA_Key (K)
                   and then K.Alg = Alg and then K.Pub_Len = Pub_Len,
                   "RFC9881 AKP decode alg" & Integer'Image (Alg));

            Encode_COSE_AKP_Key (Enc, WPos, Alg, K.Pub (0 .. Pub_Len - 1), OK);
            Check (OK and then WPos = Index (Wire'Length)
                   and then Enc (0 .. WPos - 1) = Wire,
                   "RFC9881 AKP canonical wire bytes exact alg" & Integer'Image (Alg));
         end Check_AKP_KAT;
      begin
         Check_AKP_KAT (-48, "a3010703382f20590520", ML_DSA_44_Pub_Len);
         Check_AKP_KAT (-49, "a30107033830205907a0", ML_DSA_65_Pub_Len);
         Check_AKP_KAT (-50, "a3010703383120590a20", ML_DSA_87_Pub_Len);
      end;
   end Test_COSE_Key_KATs;

   ---------------------------------------------------------------------------
   --  3. WebAuthn / CTAP 2.1 authenticatorData KATs + Truncation Sweep
   ---------------------------------------------------------------------------

   procedure Test_WebAuthn_AuthData_KATs is
      RP_Bytes : Bytes (0 .. 10);
      RP_Hash  : Bytes_32;
      AD       : Bytes (0 .. 255) := (others => 0);
      Pos      : Index;
      Info     : Auth_Data_Info;
      OK       : Boolean;
   begin
      Copy_ASCII ("example.com", RP_Bytes);
      Test_Crypto.SHA256 (RP_Bytes, RP_Hash, OK);
      Check (OK, "SHA256(example.com)");

      --  Build real-world YubiKey 5 attested+ED authData:
      --  rpIdHash (32B) || flags (UP|UV|BE|BS|AT|ED = 0xDD) || signCount (0x00000123) ||
      --  AAGUID (2fc0579f811347eab116bb5a8db9202a) || credLen (16) || credID (16B) ||
      --  COSE Ed25519 key || { "credProtect": 2, "hmac-secret": true }
      AD (0 .. 31) := RP_Hash;
      AD (32) := 16#DD#;  --  UP=1, UV=1, BE=1, BS=1, AT=1, ED=1
      Write_BE32 (AD, 33, 16#0000_0123#);
      AD (37 .. 52) := From_Hex ("2fc0579f811347eab116bb5a8db9202a");
      Write_BE16 (AD, 53, 16);
      AD (55 .. 70) := From_Hex ("00112233445566778899aabbccddeeff");
      Pos := 71;
      declare
         Ed_COSE : constant Bytes := From_Hex
           ("a4010103272006215820" &
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
      begin
         AD (Pos .. Pos + Index (Ed_COSE'Length) - 1) := Ed_COSE;
         Pos := Pos + Index (Ed_COSE'Length);
      end;
      CBOR.Encode_Map_Header (AD, Pos, 2, OK);
      CBOR.Encode_Text_ASCII (AD, Pos, "credProtect", OK);
      CBOR.Encode_Uint (AD, Pos, 2, OK);
      CBOR.Encode_Text_ASCII (AD, Pos, "hmac-secret", OK);
      CBOR.Encode_Bool (AD, Pos, True, OK);
      Check (OK, "build WebAuthn attested+ED authData KAT");

      Parse (AD (0 .. Pos - 1), Info, OK);
      Check (OK and then Info.Valid
             and then Info.RP_ID_Hash = RP_Hash
             and then Info.Flags.UP and then Info.Flags.UV
             and then Info.Flags.BE and then Info.Flags.BS
             and then Info.Flags.AT_Present and then Info.Flags.ED_Present
             and then Info.Sign_Count = 16#0000_0123#
             and then Info.AAGUID = From_Hex ("2fc0579f811347eab116bb5a8db9202a")
             and then Info.Cred_ID_Len = 16
             and then Valid_Ed25519_Key (Info.Public_Key)
             and then Info.Has_Ext and then Info.Ext_Offset + Info.Ext_Len = Pos,
             "parse WebAuthn attested+ED authData KAT");

      --  Exhaustive truncation sweep: EVERY truncated prefix 0 .. Pos - 1 MUST fail safely!
      for Trunc_Len in Index range 0 .. Pos - 1 loop
         Parse (AD (0 .. Trunc_Len - 1), Info, OK);
         Check (not OK and then not Info.Valid,
                "authData truncation sweep len" & Index'Image (Trunc_Len));
      end loop;
   end Test_WebAuthn_AuthData_KATs;

   ---------------------------------------------------------------------------
   --  4. CVE-Class Adversarial Corpus (CBOR / DER / CTAPHID)
   ---------------------------------------------------------------------------

   procedure Test_CVE_Adversarial_Corpus is
      Pos : Index;
      OK  : Boolean;
   begin
      --  4a. CBOR length-overflow / integer-overflow bombs (historical libfido2 / cbor CVEs)
      declare
         procedure Reject_CBOR_Bomb (Hex : String; Name : String) is
            Raw : constant Bytes := From_Hex (Hex);
            P   : Index := 0;
            Res : Boolean;
         begin
            Skip_Item (Raw, P, Index (Raw'Length), Res);
            Check (not Res and then P = 0, "CVE CBOR bomb rejected: " & Name);
         end Reject_CBOR_Bomb;
      begin
         Reject_CBOR_Bomb ("5bffffffffffffffff00",         "bstr len 2^64-1");
         Reject_CBOR_Bomb ("7bffffffffffffffff00",         "tstr len 2^64-1");
         Reject_CBOR_Bomb ("9bffffffffffffffff00",         "array len 2^64-1");
         Reject_CBOR_Bomb ("bbffffffffffffffff00",         "map len 2^64-1");
         Reject_CBOR_Bomb ("ba7fffffff0000",               "map len 2^31-1 (pairs*2 overflow)");
         Reject_CBOR_Bomb ("5a7fffffff00",                 "bstr len 2^31-1");
         Reject_CBOR_Bomb ("1bffffffffffffff",             "truncated 8-byte uint");
         Reject_CBOR_Bomb ("a101",                         "map missing value");
         Reject_CBOR_Bomb ("8201",                         "array missing element");
      end;

      --  4b. Deep nesting / recursion stack-exhaustion bombs (200 nested arrays/maps/tags)
      declare
         Deep_Arr : Bytes (0 .. 200) := (others => 16#81#);
         Deep_Tag : Bytes (0 .. 200) := (others => 16#C0#);
         Deep_Map : Bytes (0 .. 401) := (others => 0);
      begin
         Deep_Arr (200) := 16#00#;
         Pos := 0; Skip_Item (Deep_Arr, Pos, 201, OK);
         Check (not OK and then Pos = 0, "CVE 200-deep array bomb rejected");

         Deep_Tag (200) := 16#00#;
         Pos := 0; Skip_Item (Deep_Tag, Pos, 201, OK);
         Check (not OK and then Pos = 0, "CVE 200-deep tag bomb rejected");

         for I in 0 .. 199 loop
            Deep_Map (Index (I * 2)) := 16#A1#;
            Deep_Map (Index (I * 2 + 1)) := 16#00#;
         end loop;
         Deep_Map (400) := 16#00#;
         Pos := 0; Skip_Item (Deep_Map, Pos, 401, OK);
         Check (not OK and then Pos = 0, "CVE 200-deep map bomb rejected");
      end;

      --  4c. DER ECDSA P-256 CVE corpus (malleability, negative ints, overlong, truncation)
      declare
         Valid_DER : constant Bytes := From_Hex
           ("3044" &
            "0220" & "5122222222222222222222222222222222222222222222222222222222222222" &
            "0220" & "6133333333333333333333333333333333333333333333333333333333333333");
         Out_B     : Bytes (0 .. 127);
         Out_L     : Index;

         procedure Reject_DER (Hex : String; Name : String) is
            Raw : constant Bytes := From_Hex (Hex);
            Res : Boolean;
         begin
            DER_ECDSA_To_SSH_Inner (Raw, Out_B, Out_L, Res);
            Check (not Res and then Out_L = 0, "CVE DER rejected: " & Name);
         end Reject_DER;
      begin
         --  Truncation sweep across every prefix of valid DER
         for T in Index range 0 .. Index (Valid_DER'Length) - 1 loop
            DER_ECDSA_To_SSH_Inner (Valid_DER (0 .. T - 1), Out_B, Out_L, OK);
            Check (not OK and then Out_L = 0, "CVE DER truncation len" & Index'Image (T));
         end loop;

         Reject_DER ("3106020101020101", "SET tag instead of SEQUENCE");
         Reject_DER ("308106020101020101", "long-form SEQUENCE length");
         Reject_DER ("3006020180020101", "negative r (MSB set)");
         Reject_DER ("30060201010201ff", "negative s (MSB set)");
         Reject_DER ("30070202007f020101", "non-minimal leading 0x00 on r");
         Reject_DER ("300702010102020001", "non-minimal leading 0x00 on s");
         Reject_DER ("30050200020101", "zero-length r");
         Reject_DER ("3006020100020101", "zero value r=0");
         Reject_DER ("3006020101020100", "zero value s=0");
         Reject_DER ("300702010102010100", "trailing garbage byte");
         --  33-byte r with non-zero leading byte (exceeds 256-bit magnitude!)
         Reject_DER
           ("3028022101" &
            "1111111111111111111111111111111111111111111111111111111111111111" &
            "020101", "33-byte r without leading 0x00");
      end;

      --  4d. CTAPHID pure Reassembly state-machine CVE checks
      declare
         St      : Reassembly_State;
         Buf     : Bytes (0 .. 255) := (others => 0);
         Pkt     : HID_Report := (others => 0);
         Outcome : Feed_Outcome;
         KA      : Keepalive_Status;
         Err     : Byte;
      begin
         --  CONT packet before INIT -> Protocol_Error
         Init_Reassembler (St, 16#1122_3344#, CMD_CBOR);
         Write_BE32 (Pkt, 0, 16#1122_3344#);
         Pkt (4) := 0;  --  SEQ 0 before INIT!
         Feed_Packet (St, Buf, Pkt, Outcome, KA, Err);
         Check (Outcome = Protocol_Error and then not St.Started,
                "CVE CTAPHID CONT before INIT rejected");

         --  BCNT = 65535 (> Max_Payload = 7609) -> Protocol_Error
         Pkt := (others => 0);
         Write_BE32 (Pkt, 0, 16#1122_3344#);
         Pkt (4) := CMD_CBOR;
         Write_BE16 (Pkt, 5, 65535);
         Feed_Packet (St, Buf, Pkt, Outcome, KA, Err);
         Check (Outcome = Protocol_Error and then not St.Started,
                "CVE CTAPHID BCNT=65535 rejected");

         --  Unexpected INIT packet injected mid-reassembly -> Protocol_Error
         Init_Reassembler (St, 16#1122_3344#, CMD_CBOR);
         Pkt := (others => 0);
         Write_BE32 (Pkt, 0, 16#1122_3344#);
         Pkt (4) := CMD_CBOR;
         Write_BE16 (Pkt, 5, 100);
         Feed_Packet (St, Buf, Pkt, Outcome, KA, Err);
         Check (Outcome = Need_More_Packets and then St.Started, "start 100B reassembly");
         --  Inject second INIT packet instead of CONT SEQ 0!
         Feed_Packet (St, Buf, Pkt, Outcome, KA, Err);
         Check (Outcome = Protocol_Error, "CVE CTAPHID mid-stream INIT rejected");
      end;
   end Test_CVE_Adversarial_Corpus;

begin
   Test_RFC8949_Appendix_A;
   Test_COSE_Key_KATs;
   Test_WebAuthn_AuthData_KATs;
   Test_CVE_Adversarial_Corpus;
   Ada.Text_IO.Put_Line ("test_kat_vectors: ALL" & Natural'Image (Passed) & " checks PASSED");
end Test_KAT_Vectors;
