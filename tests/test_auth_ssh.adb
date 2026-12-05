with Ada.Text_IO;
with FIDO2;
with FIDO2.CBOR;
with FIDO2.Auth_Data;
with FIDO2.SSH;

procedure Test_Auth_SSH is
   use FIDO2;
   use FIDO2.Auth_Data;
   use FIDO2.SSH;
   use type Byte;
   use type U32;

   Passed : Natural := 0;

   procedure Check (Cond : Boolean; Name : String) is
   begin
      if not Cond then
         Ada.Text_IO.Put_Line ("FAIL: " & Name);
         raise Program_Error with Name;
      end if;
      Passed := Passed + 1;
   end Check;

   procedure Test_Auth_Data_Parser is
      Buf   : Bytes (0 .. 255) := (others => 0);
      Pos   : Index;
      Info  : Auth_Data_Info;
      OK    : Boolean;
      Ed_PK : Bytes_32;
      P_X   : Bytes_32;
      P_Y   : Bytes_32;
   begin
      for I in Index range 0 .. 31 loop
         Ed_PK (I) := Byte (16#A0# + Natural (I));
         P_X (I)   := Byte (16#10# + Natural (I));
         P_Y (I)   := Byte (16#40# + Natural (I));
      end loop;

      --  1. Plain assertion authData (37 bytes: UP | UV | BE | BS, signCount = 0x01020304)
      for I in Index range 0 .. 31 loop
         Buf (I) := Byte (I);
      end loop;
      Buf (32) := Flag_UP or Flag_UV or Flag_BE or Flag_BS;
      Write_BE32 (Buf, 33, 16#0102_0304#);

      Parse (Buf (0 .. 36), Info, OK);
      Check (OK and then Info.Valid, "parse 37B assertion authData");
      Check (Info.Flags.UP and then Info.Flags.UV and then Info.Flags.BE and then Info.Flags.BS
             and then not Info.Flags.AT_Present and then not Info.Flags.ED_Present,
             "authData flags exact");
      Check (Info.Sign_Count = 16#0102_0304#, "authData big-endian signCount");

      --  Reject trailing garbage when ED flag is clear
      Buf (37) := 16#FF#;
      Parse (Buf (0 .. 37), Info, OK);
      Check (not OK and then not Info.Valid, "reject trailing bytes without ED");

      --  Reject truncated (< 37B)
      Parse (Buf (0 .. 35), Info, OK);
      Check (not OK, "reject truncated authData");

      --  2. Attested authData with Ed25519 (-8) COSE key
      Buf := (others => 0);
      for I in Index range 0 .. 31 loop
         Buf (I) := Byte (16#50# + Natural (I));
      end loop;
      Buf (32) := Flag_UP or Flag_UV or Flag_AT;
      Write_BE32 (Buf, 33, 42);
      for I in Index range 0 .. 15 loop
         Buf (37 + I) := Byte (16#C0# + Natural (I));
      end loop;
      Write_BE16 (Buf, 53, 16);
      for I in Index range 0 .. 15 loop
         Buf (55 + I) := Byte (16#D0# + Natural (I));
      end loop;
      Pos := 55 + 16;
      --  COSE Ed25519 key: { 1: 1, 3: -8, -1: 6, -2: Ed_PK }
      CBOR.Encode_Map_Header (Buf, Pos, 4, OK);
      CBOR.Encode_Uint (Buf, Pos, 1, OK);  CBOR.Encode_Uint (Buf, Pos, 1, OK);
      CBOR.Encode_Uint (Buf, Pos, 3, OK);  CBOR.Encode_Int (Buf, Pos, -8, OK);
      CBOR.Encode_Int (Buf, Pos, -1, OK);  CBOR.Encode_Uint (Buf, Pos, 6, OK);
      CBOR.Encode_Int (Buf, Pos, -2, OK);  CBOR.Encode_Bytes (Buf, Pos, Ed_PK, OK);
      Check (OK, "encode Ed25519 COSE key");

      Parse (Buf (0 .. Pos - 1), Info, OK);
      Check (OK and then Info.Has_Attested and then Valid_Ed25519_Key (Info.Public_Key),
             "parse attested Ed25519 authData");
      Check (Info.Cred_ID_Len = 16 and then Info.Public_Key.X (0 .. 31) = Ed_PK,
             "Ed25519 credID and pubkey exact");

      --  3. Attested authData with ES256 (-7) COSE key + CBOR extension map (ED set)
      Buf (32) := Flag_UP or Flag_AT or Flag_ED;
      Pos := 55 + 16;
      Encode_COSE_P256_Key (Buf, Pos, -7, P_X, P_Y, OK);
      Check (OK, "encode ES256 COSE key");
      declare
         Ext_Start : constant Index := Pos;
      begin
         CBOR.Encode_Map_Header (Buf, Pos, 1, OK);
         CBOR.Encode_Text_ASCII (Buf, Pos, "hmac-secret", OK);
         CBOR.Encode_Bool (Buf, Pos, True, OK);
         Check (OK, "encode hmac-secret ext map");

         Parse (Buf (0 .. Pos - 1), Info, OK);
         Check (OK and then Info.Has_Attested and then Info.Has_Ext,
                "parse attested ES256 + ED authData");
         Check (Valid_P256_Key (Info.Public_Key)
                and then Info.Public_Key.X (0 .. 31) = P_X
                and then Info.Public_Key.Y (0 .. 31) = P_Y,
                "ES256 X/Y exact");
         Check (Info.Ext_Offset = Ext_Start and then Info.Ext_Len = Pos - Ext_Start,
                "extension map offset and length exact");
      end;

      --  4. Attested authData with ES384 (P-384, alg -35, 48-byte X & Y)
      declare
         Big_Buf : Bytes (0 .. 3583) := (others => 0);
         X384    : Bytes_48;
         Y384    : Bytes_48;
         Pub44   : Bytes (0 .. ML_DSA_44_Pub_Len - 1);
         Pub65   : Bytes (0 .. ML_DSA_65_Pub_Len - 1);
         Pub87   : Bytes (0 .. ML_DSA_87_Pub_Len - 1);
         Bad_Buf : Bytes (0 .. 3000) := (others => 0);
         B_Pos   : Index;
         D_Pos   : Index;
         D_Key   : COSE_Key;
      begin
         for I in Index range 0 .. 47 loop
            X384 (I) := Byte (16#30# + Natural (I));
            Y384 (I) := Byte (16#70# + Natural (I));
         end loop;
         for I in Pub44'Range loop
            Pub44 (I) := Byte ((I * 3 + 1) mod 256);
         end loop;
         for I in Pub65'Range loop
            Pub65 (I) := Byte ((I * 5 + 2) mod 256);
         end loop;
         for I in Pub87'Range loop
            Pub87 (I) := Byte ((I * 7 + 3) mod 256);
         end loop;

         Big_Buf (0 .. 70) := Buf (0 .. 70);
         Big_Buf (32) := Flag_UP or Flag_UV or Flag_AT;
         Pos := 71;
         Encode_COSE_P384_Key (Big_Buf, Pos, X384, Y384, OK);
         Check (OK, "encode ES384 COSE key");

         Parse (Big_Buf (0 .. Pos - 1), Info, OK);
         Check (OK and then Info.Has_Attested and then Valid_P384_Key (Info.Public_Key)
                and then Info.Public_Key.Coord_Len = 48
                and then Info.Public_Key.X = X384 and then Info.Public_Key.Y = Y384,
                "parse attested ES384 P-384 authData");

         --  5. Attested authData with FIPS 204 ML-DSA-44 (-48), -65 (-49), -87 (-50)
         Pos := 71;
         Encode_COSE_AKP_Key (Big_Buf, Pos, -48, Pub44, OK);
         Check (OK, "encode ML-DSA-44 AKP key");
         Parse (Big_Buf (0 .. Pos - 1), Info, OK);
         Check (OK and then Valid_ML_DSA_Key (Info.Public_Key)
                and then Info.Public_Key.Alg = -48
                and then Info.Public_Key.Pub_Len = ML_DSA_44_Pub_Len
                and then Info.Public_Key.Pub (0 .. ML_DSA_44_Pub_Len - 1) = Pub44,
                "parse attested ML-DSA-44 authData (1312B)");

         Pos := 71;
         Encode_COSE_AKP_Key (Big_Buf, Pos, -49, Pub65, OK);
         Check (OK, "encode ML-DSA-65 AKP key");
         Parse (Big_Buf (0 .. Pos - 1), Info, OK);
         Check (OK and then Valid_ML_DSA_Key (Info.Public_Key)
                and then Info.Public_Key.Alg = -49
                and then Info.Public_Key.Pub_Len = ML_DSA_65_Pub_Len
                and then Info.Public_Key.Pub (0 .. ML_DSA_65_Pub_Len - 1) = Pub65,
                "parse attested ML-DSA-65 authData (1952B)");

         --  ML-DSA-87 (2592B) + ED extension map
         Big_Buf (32) := Flag_UP or Flag_UV or Flag_AT or Flag_ED;
         Pos := 71;
         Encode_COSE_AKP_Key (Big_Buf, Pos, -50, Pub87, OK);
         Check (OK, "encode ML-DSA-87 AKP key");
         CBOR.Encode_Map_Header (Big_Buf, Pos, 1, OK);
         CBOR.Encode_Text_ASCII (Big_Buf, Pos, "hmac-secret", OK);
         CBOR.Encode_Bool (Big_Buf, Pos, True, OK);
         Check (OK, "encode ML-DSA-87 ED extension map");
         Parse (Big_Buf (0 .. Pos - 1), Info, OK);
         Check (OK and then Info.Has_Ext and then Valid_ML_DSA_Key (Info.Public_Key)
                and then Info.Public_Key.Alg = -50
                and then Info.Public_Key.Pub_Len = ML_DSA_87_Pub_Len
                and then Info.Public_Key.Pub (0 .. ML_DSA_87_Pub_Len - 1) = Pub87,
                "parse attested ML-DSA-87 + ED authData (2592B)");

         --  6. Adversarial / malformed ES384 & ML-DSA COSE key rejections:
         --  6a. P-384 (crv 2, alg -35) with 32-byte X/Y instead of 48-byte -> reject
         B_Pos := 0;
         CBOR.Encode_Map_Header (Bad_Buf, B_Pos, 5, OK);
         CBOR.Encode_Uint (Bad_Buf, B_Pos, 1, OK);  CBOR.Encode_Uint (Bad_Buf, B_Pos, 2, OK);
         CBOR.Encode_Uint (Bad_Buf, B_Pos, 3, OK);  CBOR.Encode_Int (Bad_Buf, B_Pos, -35, OK);
         CBOR.Encode_Int (Bad_Buf, B_Pos, -1, OK);  CBOR.Encode_Uint (Bad_Buf, B_Pos, 2, OK);
         CBOR.Encode_Int (Bad_Buf, B_Pos, -2, OK);  CBOR.Encode_Bytes (Bad_Buf, B_Pos, P_X, OK);
         CBOR.Encode_Int (Bad_Buf, B_Pos, -3, OK);  CBOR.Encode_Bytes (Bad_Buf, B_Pos, P_Y, OK);
         D_Pos := 0;
         Decode_COSE_Key (Bad_Buf, D_Pos, B_Pos, D_Key, OK);
         Check (not OK and then not D_Key.Valid and then D_Pos = 0,
                "reject P-384 key with 32B coordinates");

         --  6b. ML-DSA-65 (-49) with ML-DSA-44 (1312B) pubkey length mismatch -> reject
         B_Pos := 0;
         CBOR.Encode_Map_Header (Bad_Buf, B_Pos, 3, OK);
         CBOR.Encode_Uint (Bad_Buf, B_Pos, 1, OK);  CBOR.Encode_Uint (Bad_Buf, B_Pos, 7, OK);
         CBOR.Encode_Uint (Bad_Buf, B_Pos, 3, OK);  CBOR.Encode_Int (Bad_Buf, B_Pos, -49, OK);
         CBOR.Encode_Int (Bad_Buf, B_Pos, -1, OK);  CBOR.Encode_Bytes (Bad_Buf, B_Pos, Pub44, OK);
         D_Pos := 0;
         Decode_COSE_Key (Bad_Buf, D_Pos, B_Pos, D_Key, OK);
         Check (not OK and then not D_Key.Valid and then D_Pos = 0,
                "reject ML-DSA-65 key with wrong 1312B length");

         --  6c. AKP (kty 7, -48) with unexpected -2 coordinate -> reject
         B_Pos := 0;
         CBOR.Encode_Map_Header (Bad_Buf, B_Pos, 4, OK);
         CBOR.Encode_Uint (Bad_Buf, B_Pos, 1, OK);  CBOR.Encode_Uint (Bad_Buf, B_Pos, 7, OK);
         CBOR.Encode_Uint (Bad_Buf, B_Pos, 3, OK);  CBOR.Encode_Int (Bad_Buf, B_Pos, -48, OK);
         CBOR.Encode_Int (Bad_Buf, B_Pos, -1, OK);  CBOR.Encode_Bytes (Bad_Buf, B_Pos, Pub44, OK);
         CBOR.Encode_Int (Bad_Buf, B_Pos, -2, OK);  CBOR.Encode_Bytes (Bad_Buf, B_Pos, P_X, OK);
         D_Pos := 0;
         Decode_COSE_Key (Bad_Buf, D_Pos, B_Pos, D_Key, OK);
         Check (not OK and then not D_Key.Valid and then D_Pos = 0,
                "reject ML-DSA AKP key with unexpected -2 coordinate");

         --  6d. AKP (kty 7, -50) with integer crv in -1 instead of pub bstr -> reject
         B_Pos := 0;
         CBOR.Encode_Map_Header (Bad_Buf, B_Pos, 3, OK);
         CBOR.Encode_Uint (Bad_Buf, B_Pos, 1, OK);  CBOR.Encode_Uint (Bad_Buf, B_Pos, 7, OK);
         CBOR.Encode_Uint (Bad_Buf, B_Pos, 3, OK);  CBOR.Encode_Int (Bad_Buf, B_Pos, -50, OK);
         CBOR.Encode_Int (Bad_Buf, B_Pos, -1, OK);  CBOR.Encode_Uint (Bad_Buf, B_Pos, 6, OK);
         D_Pos := 0;
         Decode_COSE_Key (Bad_Buf, D_Pos, B_Pos, D_Key, OK);
         Check (not OK and then not D_Key.Valid and then D_Pos = 0,
                "reject ML-DSA AKP key with crv int instead of pub bstr");
      end;
   end Test_Auth_Data_Parser;

   procedure Test_SSH_Blobs is
      App      : Bytes (0 .. 3);
      Ed_PK    : Bytes_32;
      Ed_Sig   : Bytes_64;
      P_X, P_Y : Bytes_32;
      Blob     : Bytes (0 .. 255);
      Blob_Len : Index;
      Out_PK   : Bytes_32;
      Out_X    : Bytes_32;
      Out_Y    : Bytes_32;
      Out_Sig  : Bytes_64;
      App_Off  : Index;
      App_Len  : Index;
      Flags    : Byte;
      Counter  : U32;
      In_Off   : Index;
      In_Len   : Index;
      OK       : Boolean;
   begin
      Copy_ASCII ("ssh:", App);
      for I in Index range 0 .. 31 loop
         Ed_PK (I) := Byte (16#20# + Natural (I));
         P_X (I)   := Byte (16#30# + Natural (I));
         P_Y (I)   := Byte (16#60# + Natural (I));
      end loop;
      for I in Index range 0 .. 63 loop
         Ed_Sig (I) := Byte (16#80# + Natural (I));
      end loop;

      --  1. sk-ssh-ed25519@openssh.com public key blob round-trip
      Encode_Ed25519_Pubkey_Blob (Ed_PK, App, Blob, Blob_Len, OK);
      Check (OK and then Blob_Len = Ed25519_Pubkey_Blob_Len (4) and then Blob_Len = 74,
             "encode sk-ssh-ed25519 pubkey blob (74B)");
      Decode_Ed25519_Pubkey_Blob (Blob (0 .. Blob_Len - 1), Out_PK, App_Off, App_Len, OK);
      Check (OK and then Out_PK = Ed_PK and then App_Len = 4
             and then Matches_ASCII_At (Blob, App_Off, "ssh:"),
             "decode sk-ssh-ed25519 pubkey blob roundtrip");

      --  2. sk-ecdsa-sha2-nistp256@openssh.com public key blob round-trip
      Encode_ECDSA_P256_Pubkey_Blob (P_X, P_Y, App, Blob, Blob_Len, OK);
      Check (OK and then Blob_Len = ECDSA_Pubkey_Blob_Len (4) and then Blob_Len = 127,
             "encode sk-ecdsa-sha2-nistp256 pubkey blob (127B)");
      Decode_ECDSA_P256_Pubkey_Blob (Blob (0 .. Blob_Len - 1), Out_X, Out_Y, App_Off, App_Len, OK);
      Check (OK and then Out_X = P_X and then Out_Y = P_Y and then App_Len = 4
             and then Matches_ASCII_At (Blob, App_Off, "ssh:"),
             "decode sk-ecdsa-sha2-nistp256 pubkey blob roundtrip");

      --  3. sk-ssh-ed25519@openssh.com signature blob round-trip
      Encode_Ed25519_Sig_Blob (Ed_Sig, 16#05#, 16#0000_007B#, Blob, Blob_Len, OK);
      Check (OK and then Blob_Len = 103, "encode sk-ssh-ed25519 sig blob (103B)");
      Decode_Ed25519_Sig_Blob (Blob (0 .. Blob_Len - 1), Out_Sig, Flags, Counter, OK);
      Check (OK and then Out_Sig = Ed_Sig and then Flags = 16#05# and then Counter = 16#0000_007B#,
             "decode sk-ssh-ed25519 sig blob roundtrip");

      --  4. DER ECDSA P-256 -> sk-ecdsa-sha2-nistp256@openssh.com signature blob
      --  Construct canonical DER with 33-byte r (MSB set -> leading 0x00) and 32-byte s.
      declare
         DER : Bytes (0 .. 70) := (others => 0);
      begin
         DER (0) := 16#30#;
         DER (1) := 69;     --  2 + 33 + 2 + 32
         DER (2) := 16#02#;
         DER (3) := 33;
         DER (4) := 16#00#;
         DER (5) := 16#A5#;
         for I in Index range 6 .. 36 loop
            DER (I) := Byte (I);
         end loop;
         DER (37) := 16#02#;
         DER (38) := 32;
         DER (39) := 16#7F#;
         for I in Index range 40 .. 70 loop
            DER (I) := Byte (I);
         end loop;

         Encode_ECDSA_P256_Sig_Blob (DER, 16#01#, 99, Blob, Blob_Len, OK);
         Check (OK and then Blob_Len = 38 + 4 + (4 + 33 + 4 + 32) + 5,
                "encode sk-ecdsa-sha2-nistp256 sig blob");
         Decode_ECDSA_P256_Sig_Blob (Blob (0 .. Blob_Len - 1), In_Off, In_Len, Flags, Counter, OK);
         Check (OK and then In_Off = 42 and then In_Len = 73
                and then Flags = 16#01# and then Counter = 99,
                "decode sk-ecdsa-sha2-nistp256 sig blob roundtrip");
      end;

      --  5. Reject hostile DER signatures (negative r, non-minimal leading 0x00, r=0).
      declare
         Neg_DER : constant Bytes (0 .. 7) := (16#30#, 6, 16#02#, 1, 16#80#, 16#02#, 1, 16#01#);
         Pad_DER : constant Bytes (0 .. 8) := (16#30#, 7, 16#02#, 2, 16#00#, 16#7F#, 16#02#, 1, 16#01#);
         Zer_DER : constant Bytes (0 .. 7) := (16#30#, 6, 16#02#, 1, 16#00#, 16#02#, 1, 16#01#);
      begin
         DER_ECDSA_To_SSH_Inner (Neg_DER, Blob, Blob_Len, OK);
         Check (not OK and then Blob_Len = 0, "reject negative DER integer");
         DER_ECDSA_To_SSH_Inner (Pad_DER, Blob, Blob_Len, OK);
         Check (not OK and then Blob_Len = 0, "reject non-minimal DER leading 0x00");
         DER_ECDSA_To_SSH_Inner (Zer_DER, Blob, Blob_Len, OK);
         Check (not OK and then Blob_Len = 0, "reject r=0 DER ECDSA");
      end;
   end Test_SSH_Blobs;

begin
   Test_Auth_Data_Parser;
   Test_SSH_Blobs;
   Ada.Text_IO.Put_Line ("test_auth_ssh: ALL" & Natural'Image (Passed) & " checks PASSED");
end Test_Auth_SSH;
