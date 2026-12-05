--  SPARKFIDO2 Third-Party Interop Driver CLI:
--    1. "ssh-encode": encodes OpenSSH PROTOCOL.u2f public-key and signature
--       wire blobs via FIDO2.SSH so host `ssh-keygen -Y verify` can verify
--       real Ed25519 and ECDSA P-256 signatures independently.
--    2. "ctap2-interop": connects FIDO2.CTAPHID.Channel (64-byte HID reports)
--       over stdin/stdout hex lines and binds FIDO2.CTAP2.Crypto_Ops to real
--       FIPS SHA-256/HMAC/HKDF/AES-256-CBC + real NIST P-256 ECDH (Test_P256),
--       running a full CTAPHID + CTAP2 session against an external independent
--       Python virtual authenticator (cbor2 + Yubico fido2 + cryptography).

with Ada.Command_Line;
with Ada.Text_IO;
with FIDO2;
with FIDO2.CTAPHID;
with FIDO2.SSH;
with FIDO2.CTAP2;
with Test_Crypto;
with Test_P256;

procedure FIDO2_Interop_CLI is
   use FIDO2;
   use FIDO2.CTAPHID;
   use FIDO2.CTAP2;
   use type Byte;
   use type U32;

   function Hex_Char (N : Byte) return Character is
      Digits_Str : constant String := "0123456789abcdef";
   begin
      return Digits_Str (Natural (N) + 1);
   end Hex_Char;

   function To_Hex (Data : Bytes) return String is
      Res : String (1 .. Data'Length * 2);
   begin
      for I in 0 .. Data'Length - 1 loop
         declare
            B : constant Byte := Data (Data'First + Index (I));
         begin
            Res (I * 2 + 1) := Hex_Char (B / 16);
            Res (I * 2 + 2) := Hex_Char (B mod 16);
         end;
      end loop;
      return Res;
   end To_Hex;

   function Hex_Nibble (C : Character) return Byte is
   begin
      case C is
         when '0' .. '9' => return Byte (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return Byte (Character'Pos (C) - Character'Pos ('a') + 10);
         when 'A' .. 'F' => return Byte (Character'Pos (C) - Character'Pos ('A') + 10);
         when others     => raise Program_Error with "bad hex nibble";
      end case;
   end Hex_Nibble;

   function From_Hex (Hex : String) return Bytes is
      Len : constant Index := Index (Hex'Length / 2);
      Res : Bytes (0 .. Len - 1) := (others => 0);
   begin
      for I in Index range 0 .. Len - 1 loop
         Res (I) := Hex_Nibble (Hex (Hex'First + Natural (I) * 2)) * 16
                    + Hex_Nibble (Hex (Hex'First + Natural (I) * 2 + 1));
      end loop;
      return Res;
   end From_Hex;

   procedure Check (Cond : Boolean; Msg : String) is
   begin
      if not Cond then
         Ada.Text_IO.Put_Line (Ada.Text_IO.Standard_Error, "INTEROP FAIL: " & Msg);
         raise Program_Error with Msg;
      end if;
   end Check;

   ---------------------------------------------------------------------------
   --  Mode 1: ssh-encode (drives FIDO2.SSH for real host ssh-keygen -Y verify)
   ---------------------------------------------------------------------------

   procedure Run_SSH_Encode is
      Kind    : constant String := Ada.Text_IO.Get_Line;
      App_Hex : constant String := Ada.Text_IO.Get_Line;
      App     : constant Bytes := From_Hex (App_Hex);
      Pub_Buf : Bytes (0 .. 255);
      Pub_Len : Index;
      Sig_Buf : Bytes (0 .. 255);
      Sig_Len : Index;
      OK      : Boolean;
   begin
      if Kind = "ed25519" then
         declare
            PK  : constant Bytes_32 := From_Hex (Ada.Text_IO.Get_Line);
            Sig : constant Bytes_64 := From_Hex (Ada.Text_IO.Get_Line);
            Flg : constant Byte := Byte'Value (Ada.Text_IO.Get_Line);
            Cnt : constant U32 := U32'Value (Ada.Text_IO.Get_Line);
            K   : COSE_Key := Empty_COSE_Key;
         begin
            K.Key_Type := COSE_Kty_OKP;
            K.Alg := -8;
            K.Crv := COSE_Crv_Ed25519;
            K.X (0 .. 31) := PK;
            K.Coord_Len := 32;
            K.Valid := True;
            SSH.Encode_COSE_Pubkey_Blob (K, App, Pub_Buf, Pub_Len, OK);
            Check (OK, "Encode_COSE_Pubkey_Blob ed25519");
            SSH.Encode_Ed25519_Sig_Blob (Sig, Flg, Cnt, Sig_Buf, Sig_Len, OK);
            Check (OK, "Encode_Ed25519_Sig_Blob");
         end;
      elsif Kind = "ecdsa-p256" then
         declare
            X   : constant Bytes_32 := From_Hex (Ada.Text_IO.Get_Line);
            Y   : constant Bytes_32 := From_Hex (Ada.Text_IO.Get_Line);
            DER : constant Bytes := From_Hex (Ada.Text_IO.Get_Line);
            Flg : constant Byte := Byte'Value (Ada.Text_IO.Get_Line);
            Cnt : constant U32 := U32'Value (Ada.Text_IO.Get_Line);
            K   : COSE_Key := Empty_COSE_Key;
         begin
            K.Key_Type := COSE_Kty_EC2;
            K.Alg := -7;
            K.Crv := COSE_Crv_P256;
            K.X (0 .. 31) := X;
            K.Y (0 .. 31) := Y;
            K.Coord_Len := 32;
            K.Has_Y := True;
            K.Valid := True;
            SSH.Encode_COSE_Pubkey_Blob (K, App, Pub_Buf, Pub_Len, OK);
            Check (OK, "Encode_COSE_Pubkey_Blob ecdsa-p256");
            SSH.Encode_ECDSA_P256_Sig_Blob (DER, Flg, Cnt, Sig_Buf, Sig_Len, OK);
            Check (OK, "Encode_ECDSA_P256_Sig_Blob");
         end;
      else
         raise Program_Error with "unknown ssh-encode kind: " & Kind;
      end if;

      Ada.Text_IO.Put_Line (To_Hex (Pub_Buf (0 .. Pub_Len - 1)));
      Ada.Text_IO.Put_Line (To_Hex (Sig_Buf (0 .. Sig_Len - 1)));
      Ada.Text_IO.Flush;
   end Run_SSH_Encode;

   ---------------------------------------------------------------------------
   --  Mode 2: ctap2-interop (real CTAPHID over stdio <-> Python authenticator)
   ---------------------------------------------------------------------------

   KA_UP_Count : Natural := 0;

   procedure Stdio_Send (Report : in HID_Report; OK : out Boolean) is
   begin
      Ada.Text_IO.Put_Line ("TX:" & To_Hex (Report));
      Ada.Text_IO.Flush;
      OK := True;
   end Stdio_Send;

   procedure Stdio_Recv (Report : out HID_Report; OK : out Boolean) is
   begin
      Report := (others => 0);
      if Ada.Text_IO.End_Of_File then
         OK := False;
         return;
      end if;
      declare
         Line : constant String := Ada.Text_IO.Get_Line;
      begin
         if Line'Length /= 131 or else Line (Line'First .. Line'First + 2) /= "RX:" then
            OK := False;
            return;
         end if;
         Report := From_Hex (Line (Line'First + 3 .. Line'Last));
         OK := True;
      end;
   end Stdio_Recv;

   procedure On_KA (State : in Keepalive_Status) is
   begin
      if State = UP_Needed then
         KA_UP_Count := KA_UP_Count + 1;
      end if;
   end On_KA;

   procedure Run_CTAP2_Interop is
      Ch      : Channel;
      Ops     : constant Crypto_Ops :=
        (SHA256              => Test_Crypto.SHA256'Access,
         HMAC_SHA256         => Test_Crypto.HMAC_SHA256'Access,
         HKDF_SHA256         => Test_Crypto.HKDF_SHA256'Access,
         AES_256_CBC_Encrypt => Test_Crypto.AES_256_CBC_Encrypt'Access,
         AES_256_CBC_Decrypt => Test_Crypto.AES_256_CBC_Decrypt'Access,
         P256_Keygen         => Test_P256.Keygen'Access,
         P256_ECDH           => Test_P256.ECDH'Access,
         Random_Bytes        => Test_Crypto.Random_Bytes'Access);
      Nonce   : constant Bytes_8 := (16#A1#, 16#B2#, 16#C3#, 16#D4#, 16#E5#, 16#F6#, 16#07#, 16#18#);
      Res     : Status;
      Info    : Authenticator_Info;
      Retries : U32;
      Pwr_Cyc : Boolean;
      Tok_V1  : PIN_Token;
      Tok_V2  : PIN_Token;
      PIN_OK  : Bytes (0 .. 5);
      PIN_Bad : Bytes (0 .. 5);
      RP_SSH  : Bytes (0 .. 3);
      Meta    : Creds_Metadata;
      RP1     : RP_Entry;
      RP2     : RP_Entry;
      Cred1   : Credential_Entry;
      Cred2   : Credential_Entry;
      MC_P    : Make_Credential_Params;
      MC_R    : Make_Credential_Response;
      GA_P    : Get_Assertion_Params;
      GA_R    : Get_Assertion_Response;
      GA_R2   : Get_Assertion_Response;
      Ping_In : constant Bytes (0 .. 69) := (others => 16#5C#);
      Ping_Out : Bytes (0 .. 127);
      Ping_Ln : Index;
   begin
      Test_Crypto.Self_Test;
      Test_P256.Self_Test;

      Ch :=
        (Send_Report       => Stdio_Send'Unrestricted_Access,
         Recv_Report       => Stdio_Recv'Unrestricted_Access,
         On_Keepalive      => On_KA'Unrestricted_Access,
         CID               => 0,
         Protocol_Version  => 0,
         Device_Major      => 0,
         Device_Minor      => 0,
         Device_Build      => 0,
         Capabilities      => 0,
         Allocated         => False,
         Max_Keepalives    => 32,
         Max_Stale_Packets => 16);

      --  1. CTAPHID_INIT, PING (multi-packet 70B), WINK, CANCEL
      Init (Ch, Nonce, Res);
      Check (Res = Success and then Channel_Ready (Ch), "CTAPHID_INIT");

      Ping (Ch, Ping_In, Ping_Out, Ping_Ln, Res);
      Check (Res = Success and then Ping_Ln = 70 and then Ping_Out (0 .. 69) = Ping_In,
             "CTAPHID_PING 70B multi-packet");

      Wink (Ch, Res);
      Check (Res = Success, "CTAPHID_WINK");

      Cancel (Ch, Res);
      Check (Res = Success, "CTAPHID_CANCEL");

      --  2. GetInfo (including key 0x0A algorithms)
      Get_Info (Ch, Info, Res);
      Check (Res = Success and then Info.Valid
             and then Info.Has_FIDO_2_1 and then Info.Ext_HMAC_Secret
             and then Info.Supports_PIN_V1 and then Info.Supports_PIN_V2
             and then Info.Has_Algorithms
             and then Info.Supports_ML_DSA_65 and then Info.Supports_Ed25519
             and then Info.Supports_ES384 and then Info.Supports_ES256,
             "CTAP2 GetInfo");

      --  3. ClientPIN v1 & v2 (real NIST P-256 ECDH <-> Python cryptography!)
      Get_PIN_Retries (Ch, PIN_Proto_V2, Retries, Pwr_Cyc, Res);
      Check (Res = Success and then Retries = 8 and then not Pwr_Cyc, "ClientPIN retries");

      Copy_ASCII ("654321", PIN_OK);
      Copy_ASCII ("000000", PIN_Bad);
      Copy_ASCII ("ssh:", RP_SSH);

      Get_PIN_Token (Ch, Ops, PIN_Proto_V1, PIN_Bad, Tok_V1, Res);
      Check (Res = CTAP2_PIN_Invalid and then Token_Zeroized (Tok_V1), "ClientPIN v1 wrong PIN");

      Get_PIN_Token (Ch, Ops, PIN_Proto_V1, PIN_OK, Tok_V1, Res);
      Check (Res = Success and then Valid_PIN_Token (Tok_V1) and then Tok_V1.Len = 16,
             "ClientPIN v1 getPinToken (real P-256 ECDH)");

      Get_PIN_Token_With_Permissions
        (Ch, Ops, PIN_Proto_V2, PIN_OK, Perm_CM or Perm_GA or Perm_MC, RP_SSH, Tok_V2, Res);
      Check (Res = Success and then Valid_PIN_Token (Tok_V2) and then Tok_V2.Len = 32,
             "ClientPIN v2 getPinUvAuthTokenUsingPinWithPermissions (real P-256 ECDH + HKDF)");

      --  4. CredentialManagement (0x0A standard & 0x41 preview)
      Get_Creds_Metadata (Ch, Ops, Tok_V2, False, Meta, Res);
      Check (Res = Success and then Meta.Existing_Count = 2 and then Meta.Remaining_Count = 23,
             "CredMgmt 0x0A metadata");

      Get_Creds_Metadata (Ch, Ops, Tok_V2, True, Meta, Res);
      Check (Res = Success and then Meta.Existing_Count = 2, "CredMgmt 0x41 preview metadata");

      Enumerate_RPs_Begin (Ch, Ops, Tok_V2, False, RP1, Res);
      Check (Res = Success and then RP1.Total_RPs = 2 and then RP1.RP_ID_Len = 4
             and then Matches_ASCII_At (RP1.RP_ID, 0, "ssh:"), "CredMgmt enumerateRPsBegin ssh:");

      Enumerate_RPs_Next (Ch, False, RP2, Res);
      Check (Res = Success and then RP2.RP_ID_Len = 10
             and then Matches_ASCII_At (RP2.RP_ID, 0, "github.com"), "CredMgmt enumerateRPsNext");

      Enumerate_Credentials_Begin (Ch, Ops, Tok_V2, False, RP1.RP_ID_Hash, Cred1, Res);
      Check (Res = Success and then Cred1.Total_Credentials = 2
             and then Valid_Ed25519_Key (Cred1.Public_Key), "CredMgmt enumCredsBegin Ed25519");

      Enumerate_Credentials_Next (Ch, False, Cred2, Res);
      Check (Res = Success and then Valid_P256_Key (Cred2.Public_Key),
             "CredMgmt enumCredsNext ES256");

      --  5. MakeCredential:
      --     5a. Default PQC-first list against PQC RP "pqc.cubit" -> ML-DSA-65 (1952B)
      MC_P.Client_Data_Hash := (others => 16#3A#);
      Copy_ASCII_At ("pqc.cubit", MC_P.RP_ID, 0);
      MC_P.RP_ID_Len := 9;
      MC_P.User_ID (0 .. 3) := (1, 2, 3, 4);
      MC_P.User_ID_Len := 4;
      Copy_ASCII_At ("alice", MC_P.User_Name, 0);
      MC_P.User_Name_Len := 5;
      MC_P.Resident_Key := True;
      MC_P.Enable_HMAC_Secret := True;

      Make_Credential (Ch, Ops, MC_P, Tok_V2, MC_R, Res);
      Check (Res = Success and then Valid_ML_DSA_Key (MC_R.Auth.Public_Key)
             and then MC_R.Auth.Public_Key.Alg = -49
             and then MC_R.Auth.Public_Key.Pub_Len = ML_DSA_65_Pub_Len
             and then MC_R.HMAC_Secret_Enabled and then KA_UP_Count >= 1,
             "MakeCredential default agile -> ML-DSA-65 (1952B) + hmac-secret");

      --     5b. Default PQC-first list against classical-only RP "ssh:" -> fallback to Ed25519!
      Copy_ASCII_At ("ssh:", MC_P.RP_ID, 0);
      MC_P.RP_ID_Len := 4;
      Make_Credential (Ch, Ops, MC_P, Tok_V2, MC_R, Res);
      Check (Res = Success and then Valid_Ed25519_Key (MC_R.Auth.Public_Key),
             "MakeCredential default agile classical fallback -> Ed25519");

      --     5c. Explicit ES384 (P-384, 48B coordinates)
      MC_P.Algorithms := Single_Algorithm (COSE_ES384);
      MC_P.Enable_HMAC_Secret := False;
      Make_Credential (Ch, Ops, MC_P, Tok_V2, MC_R, Res);
      Check (Res = Success and then Valid_P384_Key (MC_R.Auth.Public_Key)
             and then MC_R.Auth.Public_Key.Coord_Len = 48,
             "MakeCredential explicit ES384");

      --     5d. Explicit ES256 with PIN v1
      MC_P.Algorithms := Single_Algorithm (COSE_ES256);
      Make_Credential (Ch, Ops, MC_P, Tok_V1, MC_R, Res);
      Check (Res = Success and then Valid_P256_Key (MC_R.Auth.Public_Key),
             "MakeCredential explicit ES256 with PIN v1");

      --  6. GetAssertion:
      --     6a. SSH Ed25519 + hmac-secret Protocol v2 (2 salts, real P-256 ECDH + HKDF + AES-CBC!)
      declare
         Salt1 : constant Bytes_32 := (others => 16#11#);
         Salt2 : constant Bytes_32 := (others => 16#22#);
         Exp1  : Bytes_32;
         Exp2  : Bytes_32;
         HS_K  : constant Bytes_32 := (others => 16#77#);
         H_OK  : Boolean;
      begin
         Test_Crypto.HMAC_SHA256 (HS_K, Salt1, Exp1, H_OK);
         Check (H_OK, "expected hmac1");
         Test_Crypto.HMAC_SHA256 (HS_K, Salt2, Exp2, H_OK);
         Check (H_OK, "expected hmac2");

         Copy_ASCII_At ("ssh:", GA_P.RP_ID, 0);
         GA_P.RP_ID_Len := 4;
         GA_P.Client_Data_Hash := (others => 16#4B#);
         GA_P.Has_Allow_Cred := False;
         GA_P.HMAC_Secret :=
           (Enabled => True, Proto => PIN_Proto_V2,
            Salt1 => Salt1, Has_Salt2 => True, Salt2 => Salt2);

         Get_Assertion (Ch, Ops, GA_P, Tok_V2, GA_R, Res);
         Check (Res = Success and then GA_R.Signature_Len = 64
                and then GA_R.Has_HMAC_Secret and then GA_R.Has_HMAC_Output2
                and then GA_R.HMAC_Output1 = Exp1 and then GA_R.HMAC_Output2 = Exp2,
                "GetAssertion SSH Ed25519 + hmac-secret v2 (real P-256 ECDH)");

         --  6b. GetNextAssertion
         Get_Next_Assertion (Ch, GA_R2, Res);
         Check (Res = Success and then GA_R2.Signature_Len >= 68,
                "GetNextAssertion ES256 DER");

         --  6c. WebAuthn ES256 + hmac-secret Protocol v1 (1 salt, real P-256 ECDH + AES-CBC!)
         Copy_ASCII_At ("github.com", GA_P.RP_ID, 0);
         GA_P.RP_ID_Len := 10;
         GA_P.Has_Allow_Cred := True;
         GA_P.Allow_Cred_ID (0 .. 15) := (others => 16#C1#);
         GA_P.Allow_Cred_ID_Len := 16;
         GA_P.HMAC_Secret :=
           (Enabled => True, Proto => PIN_Proto_V1,
            Salt1 => Salt1, Has_Salt2 => False, Salt2 => (others => 0));

         Get_Assertion (Ch, Ops, GA_P, Tok_V1, GA_R, Res);
         Check (Res = Success and then GA_R.Has_HMAC_Secret
                and then not GA_R.Has_HMAC_Output2
                and then GA_R.HMAC_Output1 = Exp1,
                "GetAssertion WebAuthn ES256 + hmac-secret v1 (real P-256 ECDH)");

         --  6d. PQC ML-DSA-65 multi-KB assertion (3309B signature across 57 CTAPHID packets)
         Copy_ASCII_At ("pqc.cubit", GA_P.RP_ID, 0);
         GA_P.RP_ID_Len := 9;
         GA_P.Has_Allow_Cred := False;
         GA_P.HMAC_Secret := No_HMAC_Secret;
         Get_Assertion (Ch, Ops, GA_P, Tok_V2, GA_R, Res);
         Check (Res = Success and then GA_R.Signature_Len = ML_DSA_65_Sig_Len,
                "GetAssertion ML-DSA-65 3309B signature over CTAPHID");
      end;

      Wipe_PIN_Token (Tok_V1);
      Wipe_PIN_Token (Tok_V2);
      Ada.Text_IO.Put_Line ("DONE:OK");
      Ada.Text_IO.Flush;
   end Run_CTAP2_Interop;

begin
   if Ada.Command_Line.Argument_Count < 1 then
      raise Program_Error with "usage: fido2_interop_cli <ssh-encode|ctap2-interop>";
   end if;
   if Ada.Command_Line.Argument (1) = "ssh-encode" then
      Run_SSH_Encode;
   elsif Ada.Command_Line.Argument (1) = "ctap2-interop" then
      Run_CTAP2_Interop;
   else
      raise Program_Error with "unknown mode: " & Ada.Command_Line.Argument (1);
   end if;
end FIDO2_Interop_CLI;
