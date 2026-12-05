--  End-to-end mock FIDO2 authenticator test over real 64-byte CTAPHID framing
--  and real pure-Ada FIPS 140-3 crypto (SHA-256, HMAC-SHA-256, HKDF-SHA-256,
--  AES-256-CBC).
--
--  Exercises:
--    1. CTAPHID_INIT channel allocation
--    2. CTAP2 GetInfo (0x04)
--    3. CTAP2 ClientPIN (0x06): Protocol v1 (getPinRetries, getKeyAgreement,
--       getPinToken, wrong PIN -> CTAP2_PIN_Invalid + zeroized token) and
--       Protocol v2 (getPinUvAuthTokenUsingPinWithPermissions with exact
--       permissions bitmask & RP ID binding)
--    4. CTAP2 CredentialManagement (0x0A standard and 0x41 preview):
--       getCredsMetadata, enumerateRPsBegin/Next, enumerateCredentialsBegin/Next
--       discovering resident "ssh:" Ed25519 + ES256 keys and "github.com" passkey
--    5. CTAP2 MakeCredential (0x01): SSH resident Ed25519 key with hmac-secret
--       extension + WebAuthn ES256 passkey, with UP_NEEDED keepalive callback
--    6. CTAP2 GetAssertion (0x02) & GetNextAssertion (0x08): SSH Ed25519
--       assertion with 2-salt hmac-secret v2 decryption, WebAuthn ES256 DER
--       assertion, and OpenSSH PROTOCOL.u2f public key & signature wire blobs.

with Ada.Text_IO;
with FIDO2;
with FIDO2.CBOR;
with FIDO2.CTAPHID;
with FIDO2.Auth_Data;
with FIDO2.SSH;
with FIDO2.CTAP2;
with Test_Crypto;

procedure Test_CTAP2_Mock is
   use FIDO2;
   use FIDO2.CTAPHID;
   use FIDO2.CTAP2;
   use type Byte;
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

   ---------------------------------------------------------------------------
   --  Mock FIDO2 Authenticator (speaks real CTAPHID + CTAP2 + FIPS crypto)
   ---------------------------------------------------------------------------

   Auth_CID      : constant U32 := 16#00AA_BBCC#;
   Auth_AAGUID   : constant Bytes_16 :=
     (16#2F#, 16#C0#, 16#57#, 16#9F#, 16#81#, 16#13#, 16#47#, 16#EA#,
      16#B1#, 16#16#, 16#BB#, 16#5A#, 16#8D#, 16#B9#, 16#20#, 16#2A#);
   Auth_PIN      : constant String := "123456";
   Auth_Priv     : constant Bytes_32 := (others => 16#5A#);
   Auth_Token_V1 : constant Bytes_32 := (others => 16#A1#);
   Auth_Token_V2 : constant Bytes_32 := (others => 16#B2#);
   HMAC_Secret_K : constant Bytes_32 := (others => 16#77#);

   SSH_Ed_Pub    : constant Bytes_32 := (0 => 16#E1#, 31 => 16#E2#, others => 16#55#);
   SSH_EC_X      : constant Bytes_32 := (0 => 16#11#, 31 => 16#12#, others => 16#33#);
   SSH_EC_Y      : constant Bytes_32 := (0 => 16#21#, 31 => 16#22#, others => 16#44#);
   P384_X        : constant Bytes_48 := (0 => 16#31#, 47 => 16#38#, others => 16#34#);
   P384_Y        : constant Bytes_48 := (0 => 16#41#, 47 => 16#48#, others => 16#44#);
   ML65_Pub      : constant Bytes (0 .. ML_DSA_65_Pub_Len - 1) :=
     (0 => 16#65#, ML_DSA_65_Pub_Len - 1 => 16#F5#, others => 16#6A#);
   ML87_Pub      : constant Bytes (0 .. ML_DSA_87_Pub_Len - 1) :=
     (0 => 16#87#, ML_DSA_87_Pub_Len - 1 => 16#F7#, others => 16#8B#);
   ML65_Sig      : constant Bytes (0 .. ML_DSA_65_Sig_Len - 1) :=
     (0 => 16#D6#, ML_DSA_65_Sig_Len - 1 => 16#E6#, others => 16#65#);
   ML87_Sig      : constant Bytes (0 .. ML_DSA_87_Sig_Len - 1) :=
     (0 => 16#D8#, ML_DSA_87_Sig_Len - 1 => 16#E8#, others => 16#87#);
   SSH_Ed_Sig    : constant Bytes_64 := (0 => 16#91#, 63 => 16#99#, others => 16#AB#);

   Mock_Supports_PQC : Boolean := True;

   --  Canonical 70-byte DER ECDSA P-256 signature (32B r, 32B s).
   Web_DER_Sig   : constant Bytes (0 .. 69) :=
     (0 => 16#30#, 1 => 68,
      2 => 16#02#, 3 => 32, 4 => 16#51#, 5 .. 35 => 16#22#,
      36 => 16#02#, 37 => 32, 38 => 16#61#, 39 .. 69 => 16#33#);

   --  Mock transport buffers (sized for multi-KB ML-DSA-87 payloads).
   Max_Q : constant := 512;
   RX_Queue : array (1 .. Max_Q) of HID_Report := (others => (others => 0));
   RX_Head  : Positive := 1;
   RX_Count : Natural := 0;

   Reasm_State : Reassembly_State;
   Reasm_Buf   : Bytes (0 .. Max_Payload - 1) := (others => 0);

   UP_Keepalives_Seen : Natural := 0;
   Last_CM_Cmd_Seen   : Byte := 0;
   Last_Perms_Seen    : U64 := 0;
   Last_RP_Bind_Len   : Index := 0;
   Last_RP_Bind       : Bytes (0 .. 63) := (others => 0);

   procedure Push_RX (Pkt : HID_Report) is
   begin
      RX_Count := RX_Count + 1;
      RX_Queue (RX_Count) := Pkt;
   end Push_RX;

   procedure Queue_Response (CID : U32; Cmd : Byte; Payload : Bytes) is
      Pkt    : HID_Report;
      Offset : Index := Min_Index (Init_Data_Size, Index (Payload'Length));
   begin
      Build_Init_Packet (CID, Cmd, Payload, Pkt);
      Push_RX (Pkt);
      for Seq in Byte range 0 .. 127 loop
         exit when Offset >= Index (Payload'Length);
         Build_Cont_Packet (CID, Seq, Payload, Offset, Pkt);
         Push_RX (Pkt);
         Offset := Offset + Min_Index (Cont_Data_Size, Index (Payload'Length) - Offset);
      end loop;
   end Queue_Response;

   procedure Queue_Keepalive (Code : Byte) is
      Pkt  : HID_Report;
      Data : constant Bytes (0 .. 0) := (0 => Code);
   begin
      Build_Init_Packet (Auth_CID, CMD_KEEPALIVE, Data, Pkt);
      Push_RX (Pkt);
   end Queue_Keepalive;

   procedure Mock_Derive_Shared
     (Proto    : PIN_Protocol;
      Peer_X   : Bytes_32;
      Peer_Y   : Bytes_32;
      AES_Key  : out Bytes_32;
      HMAC_Key : out Bytes_32)
   is
      Z        : Bytes_32;
      Zero_Slt : constant Bytes_32 := (others => 0);
      Info_H   : Bytes (0 .. 13);
      Info_A   : Bytes (0 .. 12);
      OK       : Boolean;
   begin
      Test_Crypto.P256_ECDH (Auth_Priv, Peer_X, Peer_Y, Z, OK);
      pragma Assert (OK);
      if Proto = PIN_Proto_V1 then
         Test_Crypto.SHA256 (Z, AES_Key, OK);
         pragma Assert (OK);
         HMAC_Key := AES_Key;
      else
         Copy_ASCII ("CTAP2 HMAC key", Info_H);
         Copy_ASCII ("CTAP2 AES key", Info_A);
         Test_Crypto.HKDF_SHA256 (Zero_Slt, Z, Info_H, HMAC_Key, OK);
         pragma Assert (OK);
         Test_Crypto.HKDF_SHA256 (Zero_Slt, Z, Info_A, AES_Key, OK);
         pragma Assert (OK);
      end if;
   end Mock_Derive_Shared;

   function Mock_Verify_Auth_Param
     (Proto : U64;
      Msg   : Bytes;
      Param : Bytes) return Boolean
   is
      Tag : Bytes_32;
      OK  : Boolean;
   begin
      if Proto = 1 then
         Test_Crypto.HMAC_SHA256 (Auth_Token_V1 (0 .. 15), Msg, Tag, OK);
         return OK and then Param'Length = 16 and then Bytes_Equal (Param, Tag (0 .. 15));
      elsif Proto = 2 then
         Test_Crypto.HMAC_SHA256 (Auth_Token_V2, Msg, Tag, OK);
         return OK and then Param'Length = 32 and then Bytes_Equal (Param, Tag);
      else
         return False;
      end if;
   end Mock_Verify_Auth_Param;

   procedure Handle_CTAP2 (Req : Bytes) is
      Cmd  : constant Byte := Req (0);
      Resp : Bytes (0 .. Max_CTAP_Msg - 1) := (others => 0);
      Pos  : Index := 1;
      OK   : Boolean;
   begin
      if Cmd = CMD_Get_Info then
         Resp (0) := 16#00#;
         CBOR.Encode_Map_Header (Resp, Pos, 10, OK);
         --  1: versions
         CBOR.Encode_Uint (Resp, Pos, 1, OK);
         CBOR.Encode_Array_Header (Resp, Pos, 3, OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "U2F_V2", OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "FIDO_2_0", OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "FIDO_2_1", OK);
         --  2: extensions
         CBOR.Encode_Uint (Resp, Pos, 2, OK);
         CBOR.Encode_Array_Header (Resp, Pos, 2, OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "credProtect", OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "hmac-secret", OK);
         --  3: aaguid
         CBOR.Encode_Uint (Resp, Pos, 3, OK);
         CBOR.Encode_Bytes (Resp, Pos, Auth_AAGUID, OK);
         --  4: options
         CBOR.Encode_Uint (Resp, Pos, 4, OK);
         CBOR.Encode_Map_Header (Resp, Pos, 6, OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "rk", OK);       CBOR.Encode_Bool (Resp, Pos, True, OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "up", OK);       CBOR.Encode_Bool (Resp, Pos, True, OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "uv", OK);       CBOR.Encode_Bool (Resp, Pos, False, OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "credMgmt", OK); CBOR.Encode_Bool (Resp, Pos, True, OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "clientPin", OK);
         CBOR.Encode_Bool (Resp, Pos, True, OK);
         CBOR.Encode_Text_ASCII (Resp, Pos, "pinUvAuthToken", OK);
         CBOR.Encode_Bool (Resp, Pos, True, OK);
         --  5: maxMsgSize
         CBOR.Encode_Uint (Resp, Pos, 5, OK);
         CBOR.Encode_Uint (Resp, Pos, 1200, OK);
         --  6: pinUvAuthProtocols
         CBOR.Encode_Uint (Resp, Pos, 6, OK);
         CBOR.Encode_Array_Header (Resp, Pos, 2, OK);
         CBOR.Encode_Uint (Resp, Pos, 2, OK);
         CBOR.Encode_Uint (Resp, Pos, 1, OK);
         --  7: maxCredentialCountInList
         CBOR.Encode_Uint (Resp, Pos, 7, OK);
         CBOR.Encode_Uint (Resp, Pos, 8, OK);
         --  10 (0x0A): algorithms (PQC-first agile list)
         CBOR.Encode_Uint (Resp, Pos, 10, OK);
         CBOR.Encode_Array_Header (Resp, Pos, 5, OK);
         declare
            Algs : constant array (1 .. 5) of Integer := (-49, -50, -8, -35, -7);
         begin
            for Alg_Code of Algs loop
               CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
               CBOR.Encode_Text_ASCII (Resp, Pos, "alg", OK);
               CBOR.Encode_Int (Resp, Pos, Alg_Code, OK);
               CBOR.Encode_Text_ASCII (Resp, Pos, "type", OK);
               CBOR.Encode_Text_ASCII (Resp, Pos, "public-key", OK);
            end loop;
         end;
         --  13: minPINLength
         CBOR.Encode_Uint (Resp, Pos, 13, OK);
         CBOR.Encode_Uint (Resp, Pos, 4, OK);
         --  14: firmwareVersion
         CBOR.Encode_Uint (Resp, Pos, 14, OK);
         CBOR.Encode_Uint (Resp, Pos, 16#0005_0701#, OK);
         pragma Assert (OK);
         Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. Pos - 1));

      elsif Cmd = CMD_Client_PIN then
         declare
            R_Pos       : Index := 1;
            Limit       : constant Index := Index (Req'Length);
            Pairs       : Index;
            Key         : U64;
            Proto_N     : U64 := 1;
            Subcmd      : U64 := 0;
            Peer_Key    : COSE_Key := Empty_COSE_Key;
            PIN_Enc_Off : Index := 0;
            PIN_Enc_Len : Index := 0;
            Perms       : U64 := 0;
            RP_Off      : Index := 0;
            RP_Len      : Index := 0;
            Pub_X, Pub_Y : Bytes_32;
         begin
            CBOR.Decode_Map_Header (Req, R_Pos, Limit, Pairs, OK);
            pragma Assert (OK);
            for I in Index range 1 .. Pairs loop
               CBOR.Decode_Uint (Req, R_Pos, Limit, Key, OK);
               pragma Assert (OK);
               case Key is
                  when 1 => CBOR.Decode_Uint (Req, R_Pos, Limit, Proto_N, OK);
                  when 2 => CBOR.Decode_Uint (Req, R_Pos, Limit, Subcmd, OK);
                  when 3 => Auth_Data.Decode_COSE_Key (Req, R_Pos, Limit, Peer_Key, OK);
                  when 6 => CBOR.Decode_Bytes (Req, R_Pos, Limit, PIN_Enc_Off, PIN_Enc_Len, OK);
                  when 9 => CBOR.Decode_Uint (Req, R_Pos, Limit, Perms, OK);
                  when 10 => CBOR.Decode_Text (Req, R_Pos, Limit, RP_Off, RP_Len, OK);
                  when others => CBOR.Skip_Item (Req, R_Pos, Limit, OK);
               end case;
               pragma Assert (OK);
            end loop;

            if Subcmd = 1 then  --  getPinRetries
               Resp (0) := 16#00#;
               CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
               CBOR.Encode_Uint (Resp, Pos, 3, OK); CBOR.Encode_Uint (Resp, Pos, 8, OK);
               CBOR.Encode_Uint (Resp, Pos, 4, OK); CBOR.Encode_Bool (Resp, Pos, False, OK);
               Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. Pos - 1));

            elsif Subcmd = 2 then  --  getKeyAgreement
               Test_Crypto.Mock_Derive_Public (Auth_Priv, Pub_X, Pub_Y);
               Resp (0) := 16#00#;
               CBOR.Encode_Map_Header (Resp, Pos, 1, OK);
               CBOR.Encode_Uint (Resp, Pos, 1, OK);
               Auth_Data.Encode_COSE_P256_Key (Resp, Pos, -25, Pub_X, Pub_Y, OK);
               Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. Pos - 1));

            elsif Subcmd = 5 or else Subcmd = 9 then
               declare
                  Proto        : constant PIN_Protocol :=
                    (if Proto_N = 2 then PIN_Proto_V2 else PIN_Proto_V1);
                  AES_K, MAC_K : Bytes_32;
                  Dec_Hash     : Bytes_16;
                  Exp_PIN_B    : Bytes (0 .. Auth_PIN'Length - 1);
                  Exp_Digest   : Bytes_32;
                  Zero_IV      : constant Bytes_16 := (others => 0);
                  Enc_Tok      : Bytes (0 .. 47) := (others => 0);
                  Enc_Tok_Len  : Index;
               begin
                  Mock_Derive_Shared
                    (Proto, Peer_Key.X (0 .. 31), Peer_Key.Y (0 .. 31), AES_K, MAC_K);
                  if Proto = PIN_Proto_V1 then
                     pragma Assert (PIN_Enc_Len = 16);
                     Test_Crypto.AES_256_CBC_Decrypt
                       (AES_K, Zero_IV, Req (PIN_Enc_Off .. PIN_Enc_Off + 15), Dec_Hash, OK);
                  else
                     pragma Assert (PIN_Enc_Len = 32);
                     Test_Crypto.AES_256_CBC_Decrypt
                       (AES_K, Req (PIN_Enc_Off .. PIN_Enc_Off + 15),
                        Req (PIN_Enc_Off + 16 .. PIN_Enc_Off + 31), Dec_Hash, OK);
                  end if;
                  pragma Assert (OK);

                  Copy_ASCII (Auth_PIN, Exp_PIN_B);
                  Test_Crypto.SHA256 (Exp_PIN_B, Exp_Digest, OK);
                  if Dec_Hash /= Exp_Digest (0 .. 15) then
                     Resp (0) := 16#31#;  --  CTAP2_ERR_PIN_INVALID
                     Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. 0));
                     return;
                  end if;

                  Last_Perms_Seen := Perms;
                  Last_RP_Bind_Len := RP_Len;
                  if RP_Len > 0 then
                     Last_RP_Bind (0 .. RP_Len - 1) := Req (RP_Off .. RP_Off + RP_Len - 1);
                  end if;

                  if Proto = PIN_Proto_V1 then
                     Test_Crypto.AES_256_CBC_Encrypt
                       (AES_K, Zero_IV, Auth_Token_V1 (0 .. 15), Enc_Tok (0 .. 15), OK);
                     Enc_Tok_Len := 16;
                  else
                     declare
                        IV : Bytes_16;
                     begin
                        Test_Crypto.Random_Bytes (IV, OK);
                        Enc_Tok (0 .. 15) := IV;
                        Test_Crypto.AES_256_CBC_Encrypt
                          (AES_K, IV, Auth_Token_V2, Enc_Tok (16 .. 47), OK);
                        Enc_Tok_Len := 48;
                     end;
                  end if;
                  pragma Assert (OK);

                  Resp (0) := 16#00#;
                  CBOR.Encode_Map_Header (Resp, Pos, 1, OK);
                  CBOR.Encode_Uint (Resp, Pos, 2, OK);
                  CBOR.Encode_Bytes (Resp, Pos, Enc_Tok (0 .. Enc_Tok_Len - 1), OK);
                  Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. Pos - 1));
               end;
            end if;
         end;

      elsif Cmd = CMD_Cred_Mgmt or else Cmd = CMD_Cred_Mgmt_Preview then
         Last_CM_Cmd_Seen := Cmd;
         declare
            R_Pos     : Index := 1;
            Limit     : constant Index := Index (Req'Length);
            Pairs     : Index;
            Key       : U64;
            Subcmd    : U64 := 0;
            Proto_N   : U64 := 2;
            Param_Off : Index := 0;
            Param_Len : Index := 0;
            Sub_Start : Index := 0;
            Sub_End   : Index := 0;
            SSH_Bytes : Bytes (0 .. 3);
            GH_Bytes  : Bytes (0 .. 9);
            SSH_Hash  : Bytes_32;
            GH_Hash   : Bytes_32;
         begin
            Copy_ASCII ("ssh:", SSH_Bytes);
            Copy_ASCII ("github.com", GH_Bytes);
            Test_Crypto.SHA256 (SSH_Bytes, SSH_Hash, OK);
            Test_Crypto.SHA256 (GH_Bytes, GH_Hash, OK);

            CBOR.Decode_Map_Header (Req, R_Pos, Limit, Pairs, OK);
            pragma Assert (OK);
            for I in Index range 1 .. Pairs loop
               CBOR.Decode_Uint (Req, R_Pos, Limit, Key, OK);
               case Key is
                  when 1 => CBOR.Decode_Uint (Req, R_Pos, Limit, Subcmd, OK);
                  when 2 =>
                     Sub_Start := R_Pos;
                     CBOR.Skip_Item (Req, R_Pos, Limit, OK);
                     Sub_End := R_Pos;
                  when 3 => CBOR.Decode_Uint (Req, R_Pos, Limit, Proto_N, OK);
                  when 4 => CBOR.Decode_Bytes (Req, R_Pos, Limit, Param_Off, Param_Len, OK);
                  when others => CBOR.Skip_Item (Req, R_Pos, Limit, OK);
               end case;
               pragma Assert (OK);
            end loop;

            --  Verify pinUvAuthParam for authenticated subcommands 1, 2, 4.
            if Subcmd = 1 or else Subcmd = 2 then
               declare
                  Msg : constant Bytes (0 .. 0) := (0 => Byte (Subcmd));
               begin
                  if not Mock_Verify_Auth_Param
                    (Proto_N, Msg, Req (Param_Off .. Param_Off + Param_Len - 1))
                  then
                     Resp (0) := 16#33#;  --  PIN_AUTH_INVALID
                     Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. 0));
                     return;
                  end if;
               end;
            elsif Subcmd = 4 then
               declare
                  Sub_Len : constant Index := Sub_End - Sub_Start;
                  Msg     : Bytes (0 .. Sub_Len);
               begin
                  Msg (0) := 4;
                  Msg (1 .. Sub_Len) := Req (Sub_Start .. Sub_End - 1);
                  if not Mock_Verify_Auth_Param
                    (Proto_N, Msg, Req (Param_Off .. Param_Off + Param_Len - 1))
                  then
                     Resp (0) := 16#33#;
                     Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. 0));
                     return;
                  end if;
               end;
            end if;

            Resp (0) := 16#00#;
            if Subcmd = 1 then  --  getCredsMetadata
               CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
               CBOR.Encode_Uint (Resp, Pos, 1, OK); CBOR.Encode_Uint (Resp, Pos, 3, OK);
               CBOR.Encode_Uint (Resp, Pos, 2, OK); CBOR.Encode_Uint (Resp, Pos, 22, OK);

            elsif Subcmd = 2 then  --  enumerateRPsBegin -> "ssh:" (total 2)
               CBOR.Encode_Map_Header (Resp, Pos, 3, OK);
               CBOR.Encode_Uint (Resp, Pos, 3, OK);
               CBOR.Encode_Map_Header (Resp, Pos, 1, OK);
               CBOR.Encode_Text_ASCII (Resp, Pos, "id", OK);
               CBOR.Encode_Text_ASCII (Resp, Pos, "ssh:", OK);
               CBOR.Encode_Uint (Resp, Pos, 4, OK);
               CBOR.Encode_Bytes (Resp, Pos, SSH_Hash, OK);
               CBOR.Encode_Uint (Resp, Pos, 5, OK);
               CBOR.Encode_Uint (Resp, Pos, 2, OK);

            elsif Subcmd = 3 then  --  enumerateRPsNext -> "github.com"
               CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
               CBOR.Encode_Uint (Resp, Pos, 3, OK);
               CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
               CBOR.Encode_Text_ASCII (Resp, Pos, "id", OK);
               CBOR.Encode_Text_ASCII (Resp, Pos, "github.com", OK);
               CBOR.Encode_Text_ASCII (Resp, Pos, "name", OK);
               CBOR.Encode_Text_ASCII (Resp, Pos, "GitHub", OK);
               CBOR.Encode_Uint (Resp, Pos, 4, OK);
               CBOR.Encode_Bytes (Resp, Pos, GH_Hash, OK);

            elsif Subcmd = 4 then  --  enumerateCredentialsBegin -> SSH Ed25519 key (total 2)
               declare
                  UID  : constant Bytes (0 .. 3) := (1, 2, 3, 4);
                  CID1 : constant Bytes (0 .. 15) := (others => 16#C1#);
               begin
                  CBOR.Encode_Map_Header (Resp, Pos, 5, OK);
                  CBOR.Encode_Uint (Resp, Pos, 6, OK);
                  CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "id", OK);
                  CBOR.Encode_Bytes (Resp, Pos, UID, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "name", OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "openssh-ed25519", OK);
                  CBOR.Encode_Uint (Resp, Pos, 7, OK);
                  CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "id", OK);
                  CBOR.Encode_Bytes (Resp, Pos, CID1, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "type", OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "public-key", OK);
                  CBOR.Encode_Uint (Resp, Pos, 8, OK);
                  CBOR.Encode_Map_Header (Resp, Pos, 4, OK);
                  CBOR.Encode_Uint (Resp, Pos, 1, OK);  CBOR.Encode_Uint (Resp, Pos, 1, OK);
                  CBOR.Encode_Uint (Resp, Pos, 3, OK);  CBOR.Encode_Int (Resp, Pos, -8, OK);
                  CBOR.Encode_Int (Resp, Pos, -1, OK);  CBOR.Encode_Uint (Resp, Pos, 6, OK);
                  CBOR.Encode_Int (Resp, Pos, -2, OK);  CBOR.Encode_Bytes (Resp, Pos, SSH_Ed_Pub, OK);
                  CBOR.Encode_Uint (Resp, Pos, 9, OK);  CBOR.Encode_Uint (Resp, Pos, 2, OK);
                  CBOR.Encode_Uint (Resp, Pos, 10, OK); CBOR.Encode_Uint (Resp, Pos, 2, OK);
               end;

            elsif Subcmd = 5 then  --  enumerateCredentialsNext -> SSH ES256 key
               declare
                  UID  : constant Bytes (0 .. 3) := (5, 6, 7, 8);
                  CID2 : constant Bytes (0 .. 15) := (others => 16#C2#);
               begin
                  CBOR.Encode_Map_Header (Resp, Pos, 3, OK);
                  CBOR.Encode_Uint (Resp, Pos, 6, OK);
                  CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "id", OK);
                  CBOR.Encode_Bytes (Resp, Pos, UID, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "name", OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "openssh-p256", OK);
                  CBOR.Encode_Uint (Resp, Pos, 7, OK);
                  CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "id", OK);
                  CBOR.Encode_Bytes (Resp, Pos, CID2, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "type", OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "public-key", OK);
                  CBOR.Encode_Uint (Resp, Pos, 8, OK);
                  Auth_Data.Encode_COSE_P256_Key (Resp, Pos, -7, SSH_EC_X, SSH_EC_Y, OK);
               end;
            end if;
            Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. Pos - 1));
         end;

      elsif Cmd = CMD_Make_Credential then
         --  Emit UP_NEEDED keepalive to exercise compositor touch prompt callback!
         Queue_Keepalive (KA_Processing);
         Queue_Keepalive (KA_UP_Needed);

         declare
            R_Pos     : Index := 1;
            Limit     : constant Index := Index (Req'Length);
            Pairs     : Index;
            Key       : U64;
            CDH_Off   : Index := 0;
            CDH_Len   : Index := 0;
            Param_Off : Index := 0;
            Param_Len : Index := 0;
            Proto_N   : U64 := 0;
            Want_HS   : Boolean := False;
            Req_Alg   : Integer := 0;
            AD        : Bytes (0 .. 3583) := (others => 0);
            AD_Pos    : Index;
            Cred_ID   : constant Bytes (0 .. 15) := (others => 16#7E#);
         begin
            CBOR.Decode_Map_Header (Req, R_Pos, Limit, Pairs, OK);
            pragma Assert (OK);
            for I in Index range 1 .. Pairs loop
               CBOR.Decode_Uint (Req, R_Pos, Limit, Key, OK);
               case Key is
                  when 1 => CBOR.Decode_Bytes (Req, R_Pos, Limit, CDH_Off, CDH_Len, OK);
                  when 4 =>
                     --  Walk ordered pubKeyCredParams array and pick first supported alg!
                     declare
                        Arr_Cnt, M_Cnt : Index;
                        KO, KL         : Index;
                        Cand_Alg       : Integer;
                     begin
                        CBOR.Decode_Array_Header (Req, R_Pos, Limit, Arr_Cnt, OK);
                        for A in Index range 1 .. Arr_Cnt loop
                           Cand_Alg := 0;
                           CBOR.Decode_Map_Header (Req, R_Pos, Limit, M_Cnt, OK);
                           for J in Index range 1 .. M_Cnt loop
                              CBOR.Decode_Text (Req, R_Pos, Limit, KO, KL, OK);
                              if KL = 3 and then Matches_ASCII_At (Req, KO, "alg") then
                                 CBOR.Decode_Int (Req, R_Pos, Limit, Cand_Alg, OK);
                              else
                                 CBOR.Skip_Item (Req, R_Pos, Limit, OK);
                              end if;
                           end loop;
                           if Req_Alg = 0 then
                              if Cand_Alg = -8 or else Cand_Alg = -7 or else Cand_Alg = -35
                                or else (Mock_Supports_PQC
                                         and then (Cand_Alg = -49 or else Cand_Alg = -50))
                              then
                                 Req_Alg := Cand_Alg;
                              end if;
                           end if;
                        end loop;
                     end;
                  when 6 =>
                     Want_HS := True;
                     CBOR.Skip_Item (Req, R_Pos, Limit, OK);
                  when 8 => CBOR.Decode_Bytes (Req, R_Pos, Limit, Param_Off, Param_Len, OK);
                  when 9 => CBOR.Decode_Uint (Req, R_Pos, Limit, Proto_N, OK);
                  when others => CBOR.Skip_Item (Req, R_Pos, Limit, OK);
               end case;
               pragma Assert (OK);
            end loop;

            if Proto_N /= 0 then
               pragma Assert (CDH_Len = 32);
               if not Mock_Verify_Auth_Param
                 (Proto_N, Req (CDH_Off .. CDH_Off + 31),
                  Req (Param_Off .. Param_Off + Param_Len - 1))
               then
                  Resp (0) := 16#33#;
                  Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. 0));
                  return;
               end if;
            end if;

            --  Build authentic attested authData.
            for I in Index range 0 .. 31 loop
               AD (I) := Byte (I + 1);
            end loop;
            AD (32) := Auth_Data.Flag_UP or Auth_Data.Flag_UV or Auth_Data.Flag_AT
              or (if Want_HS then Auth_Data.Flag_ED else 0);
            Write_BE32 (AD, 33, 1);
            AD (37 .. 52) := Auth_AAGUID;
            Write_BE16 (AD, 53, 16);
            AD (55 .. 70) := Cred_ID;
            AD_Pos := 71;
            if Req_Alg = -8 then
               CBOR.Encode_Map_Header (AD, AD_Pos, 4, OK);
               CBOR.Encode_Uint (AD, AD_Pos, 1, OK);  CBOR.Encode_Uint (AD, AD_Pos, 1, OK);
               CBOR.Encode_Uint (AD, AD_Pos, 3, OK);  CBOR.Encode_Int (AD, AD_Pos, -8, OK);
               CBOR.Encode_Int (AD, AD_Pos, -1, OK);  CBOR.Encode_Uint (AD, AD_Pos, 6, OK);
               CBOR.Encode_Int (AD, AD_Pos, -2, OK);  CBOR.Encode_Bytes (AD, AD_Pos, SSH_Ed_Pub, OK);
            elsif Req_Alg = -35 then
               Auth_Data.Encode_COSE_P384_Key (AD, AD_Pos, P384_X, P384_Y, OK);
            elsif Req_Alg = -49 then
               Auth_Data.Encode_COSE_AKP_Key (AD, AD_Pos, -49, ML65_Pub, OK);
            elsif Req_Alg = -50 then
               Auth_Data.Encode_COSE_AKP_Key (AD, AD_Pos, -50, ML87_Pub, OK);
            else
               Auth_Data.Encode_COSE_P256_Key (AD, AD_Pos, -7, SSH_EC_X, SSH_EC_Y, OK);
            end if;
            if Want_HS then
               CBOR.Encode_Map_Header (AD, AD_Pos, 1, OK);
               CBOR.Encode_Text_ASCII (AD, AD_Pos, "hmac-secret", OK);
               CBOR.Encode_Bool (AD, AD_Pos, True, OK);
            end if;

            Resp (0) := 16#00#;
            CBOR.Encode_Map_Header (Resp, Pos, 3, OK);
            CBOR.Encode_Uint (Resp, Pos, 1, OK);
            CBOR.Encode_Text_ASCII (Resp, Pos, "packed", OK);
            CBOR.Encode_Uint (Resp, Pos, 2, OK);
            CBOR.Encode_Bytes (Resp, Pos, AD (0 .. AD_Pos - 1), OK);
            CBOR.Encode_Uint (Resp, Pos, 3, OK);
            CBOR.Encode_Map_Header (Resp, Pos, 0, OK);
            Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. Pos - 1));
         end;

      elsif Cmd = CMD_Get_Assertion then
         Queue_Keepalive (KA_UP_Needed);

         declare
            R_Pos       : Index := 1;
            Limit       : constant Index := Index (Req'Length);
            Pairs       : Index;
            Key         : U64;
            RP_Off      : Index := 0;
            RP_Len      : Index := 0;
            CDH_Off     : Index := 0;
            CDH_Len     : Index := 0;
            Param_Off   : Index := 0;
            Param_Len   : Index := 0;
            Proto_N     : U64 := 0;
            Has_HS      : Boolean := False;
            HS_Peer     : COSE_Key := Empty_COSE_Key;
            Salt_Off    : Index := 0;
            Salt_Len    : Index := 0;
            SAuth_Off   : Index := 0;
            SAuth_Len   : Index := 0;
            HS_Proto_N  : U64 := 2;
            RP_Hash     : Bytes_32;
            AD          : Bytes (0 .. 255) := (others => 0);
            AD_Pos      : Index := 37;
            Is_SSH      : Boolean;
         begin
            CBOR.Decode_Map_Header (Req, R_Pos, Limit, Pairs, OK);
            pragma Assert (OK);
            for I in Index range 1 .. Pairs loop
               CBOR.Decode_Uint (Req, R_Pos, Limit, Key, OK);
               case Key is
                  when 1 => CBOR.Decode_Text (Req, R_Pos, Limit, RP_Off, RP_Len, OK);
                  when 2 => CBOR.Decode_Bytes (Req, R_Pos, Limit, CDH_Off, CDH_Len, OK);
                  when 4 =>
                     --  Parse extensions { "hmac-secret": { 1..4 } }
                     declare
                        E_Pairs, HS_Pairs : Index;
                        KO, KL            : Index;
                        HK                : U64;
                     begin
                        CBOR.Decode_Map_Header (Req, R_Pos, Limit, E_Pairs, OK);
                        for E in Index range 1 .. E_Pairs loop
                           CBOR.Decode_Text (Req, R_Pos, Limit, KO, KL, OK);
                           if KL = 11 and then Matches_ASCII_At (Req, KO, "hmac-secret") then
                              Has_HS := True;
                              CBOR.Decode_Map_Header (Req, R_Pos, Limit, HS_Pairs, OK);
                              for H in Index range 1 .. HS_Pairs loop
                                 CBOR.Decode_Uint (Req, R_Pos, Limit, HK, OK);
                                 case HK is
                                    when 1 => Auth_Data.Decode_COSE_Key (Req, R_Pos, Limit, HS_Peer, OK);
                                    when 2 => CBOR.Decode_Bytes (Req, R_Pos, Limit, Salt_Off, Salt_Len, OK);
                                    when 3 => CBOR.Decode_Bytes (Req, R_Pos, Limit, SAuth_Off, SAuth_Len, OK);
                                    when 4 => CBOR.Decode_Uint (Req, R_Pos, Limit, HS_Proto_N, OK);
                                    when others => CBOR.Skip_Item (Req, R_Pos, Limit, OK);
                                 end case;
                                 pragma Assert (OK);
                              end loop;
                           else
                              CBOR.Skip_Item (Req, R_Pos, Limit, OK);
                           end if;
                        end loop;
                     end;
                  when 6 => CBOR.Decode_Bytes (Req, R_Pos, Limit, Param_Off, Param_Len, OK);
                  when 7 => CBOR.Decode_Uint (Req, R_Pos, Limit, Proto_N, OK);
                  when others => CBOR.Skip_Item (Req, R_Pos, Limit, OK);
               end case;
               pragma Assert (OK);
            end loop;

            if Proto_N /= 0 then
               pragma Assert (CDH_Len = 32);
               if not Mock_Verify_Auth_Param
                 (Proto_N, Req (CDH_Off .. CDH_Off + 31),
                  Req (Param_Off .. Param_Off + Param_Len - 1))
               then
                  Resp (0) := 16#33#;
                  Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. 0));
                  return;
               end if;
            end if;

            Is_SSH := (RP_Len = 4 and then Matches_ASCII_At (Req, RP_Off, "ssh:"));
            Test_Crypto.SHA256 (Req (RP_Off .. RP_Off + RP_Len - 1), RP_Hash, OK);
            AD (0 .. 31) := RP_Hash;
            AD (32) := Auth_Data.Flag_UP or Auth_Data.Flag_UV
              or (if Has_HS then Auth_Data.Flag_ED else 0);
            Write_BE32 (AD, 33, (if Is_SSH then 16#0000_002A# else 16#0000_0007#));

            if Has_HS then
               declare
                  HS_Proto     : constant PIN_Protocol :=
                    (if HS_Proto_N = 2 then PIN_Proto_V2 else PIN_Proto_V1);
                  AES_K, MAC_K : Bytes_32;
                  Mac_Check    : Bytes_32;
                  Salts_Plain  : Bytes (0 .. 63) := (others => 0);
                  Out_Plain    : Bytes (0 .. 63) := (others => 0);
                  Out_Enc      : Bytes (0 .. 79) := (others => 0);
                  IV           : Bytes_16;
               begin
                  Mock_Derive_Shared
                    (HS_Proto, HS_Peer.X (0 .. 31), HS_Peer.Y (0 .. 31), AES_K, MAC_K);
                  Test_Crypto.HMAC_SHA256
                    (MAC_K, Req (Salt_Off .. Salt_Off + Salt_Len - 1), Mac_Check, OK);
                  pragma Assert (OK and then SAuth_Len = 32
                                 and then Bytes_Equal (Req (SAuth_Off .. SAuth_Off + 31), Mac_Check));
                  --  Protocol v2: 16B IV + 64B encrypted 2-salt payload = 80B
                  pragma Assert (Salt_Len = 80);
                  Test_Crypto.AES_256_CBC_Decrypt
                    (AES_K, Req (Salt_Off .. Salt_Off + 15),
                     Req (Salt_Off + 16 .. Salt_Off + 79), Salts_Plain, OK);
                  pragma Assert (OK);
                  Test_Crypto.HMAC_SHA256 (HMAC_Secret_K, Salts_Plain (0 .. 31), Out_Plain (0 .. 31), OK);
                  Test_Crypto.HMAC_SHA256 (HMAC_Secret_K, Salts_Plain (32 .. 63), Out_Plain (32 .. 63), OK);
                  Test_Crypto.Random_Bytes (IV, OK);
                  Out_Enc (0 .. 15) := IV;
                  Test_Crypto.AES_256_CBC_Encrypt (AES_K, IV, Out_Plain, Out_Enc (16 .. 79), OK);
                  CBOR.Encode_Map_Header (AD, AD_Pos, 1, OK);
                  CBOR.Encode_Text_ASCII (AD, AD_Pos, "hmac-secret", OK);
                  CBOR.Encode_Bytes (AD, AD_Pos, Out_Enc, OK);
               end;
            end if;

            Resp (0) := 16#00#;
            if Is_SSH then
               declare
                  CID1 : constant Bytes (0 .. 15) := (others => 16#C1#);
                  UID  : constant Bytes (0 .. 3) := (1, 2, 3, 4);
               begin
                  CBOR.Encode_Map_Header (Resp, Pos, 5, OK);
                  CBOR.Encode_Uint (Resp, Pos, 1, OK);
                  CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "id", OK);
                  CBOR.Encode_Bytes (Resp, Pos, CID1, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "type", OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "public-key", OK);
                  CBOR.Encode_Uint (Resp, Pos, 2, OK);
                  CBOR.Encode_Bytes (Resp, Pos, AD (0 .. AD_Pos - 1), OK);
                  CBOR.Encode_Uint (Resp, Pos, 3, OK);
                  CBOR.Encode_Bytes (Resp, Pos, SSH_Ed_Sig, OK);
                  CBOR.Encode_Uint (Resp, Pos, 4, OK);
                  CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "id", OK);
                  CBOR.Encode_Bytes (Resp, Pos, UID, OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "name", OK);
                  CBOR.Encode_Text_ASCII (Resp, Pos, "openssh-ed25519", OK);
                  CBOR.Encode_Uint (Resp, Pos, 5, OK);
                  CBOR.Encode_Uint (Resp, Pos, 2, OK);
               end;
            elsif RP_Len = 10 and then Matches_ASCII_At (Req, RP_Off, "pqc65.test") then
               CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
               CBOR.Encode_Uint (Resp, Pos, 2, OK);
               CBOR.Encode_Bytes (Resp, Pos, AD (0 .. AD_Pos - 1), OK);
               CBOR.Encode_Uint (Resp, Pos, 3, OK);
               CBOR.Encode_Bytes (Resp, Pos, ML65_Sig, OK);
            elsif RP_Len = 10 and then Matches_ASCII_At (Req, RP_Off, "pqc87.test") then
               CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
               CBOR.Encode_Uint (Resp, Pos, 2, OK);
               CBOR.Encode_Bytes (Resp, Pos, AD (0 .. AD_Pos - 1), OK);
               CBOR.Encode_Uint (Resp, Pos, 3, OK);
               CBOR.Encode_Bytes (Resp, Pos, ML87_Sig, OK);
            else
               CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
               CBOR.Encode_Uint (Resp, Pos, 2, OK);
               CBOR.Encode_Bytes (Resp, Pos, AD (0 .. AD_Pos - 1), OK);
               CBOR.Encode_Uint (Resp, Pos, 3, OK);
               CBOR.Encode_Bytes (Resp, Pos, Web_DER_Sig, OK);
            end if;
            Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. Pos - 1));

         end;

      elsif Cmd = CMD_Get_Next_Assertion then
         declare
            SSH_Bytes : Bytes (0 .. 3);
            RP_Hash   : Bytes_32;
            AD        : Bytes (0 .. 36) := (others => 0);
            CID2      : constant Bytes (0 .. 15) := (others => 16#C2#);
         begin
            Copy_ASCII ("ssh:", SSH_Bytes);
            Test_Crypto.SHA256 (SSH_Bytes, RP_Hash, OK);
            AD (0 .. 31) := RP_Hash;
            AD (32) := Auth_Data.Flag_UP or Auth_Data.Flag_UV;
            Write_BE32 (AD, 33, 16#0000_002B#);

            Resp (0) := 16#00#;
            CBOR.Encode_Map_Header (Resp, Pos, 3, OK);
            CBOR.Encode_Uint (Resp, Pos, 1, OK);
            CBOR.Encode_Map_Header (Resp, Pos, 2, OK);
            CBOR.Encode_Text_ASCII (Resp, Pos, "id", OK);
            CBOR.Encode_Bytes (Resp, Pos, CID2, OK);
            CBOR.Encode_Text_ASCII (Resp, Pos, "type", OK);
            CBOR.Encode_Text_ASCII (Resp, Pos, "public-key", OK);
            CBOR.Encode_Uint (Resp, Pos, 2, OK);
            CBOR.Encode_Bytes (Resp, Pos, AD, OK);
            CBOR.Encode_Uint (Resp, Pos, 3, OK);
            CBOR.Encode_Bytes (Resp, Pos, Web_DER_Sig, OK);
            Queue_Response (Auth_CID, CMD_CBOR, Resp (0 .. Pos - 1));
         end;
      end if;
   end Handle_CTAP2;

   procedure Mock_Send (Report : in HID_Report; OK : out Boolean) is
      CID     : constant U32 := Read_BE32 (Report, 0);
      Tag     : constant Byte := Report (4);
      Outcome : Feed_Outcome;
      KA_S    : Keepalive_Status;
      Err_C   : Byte;
   begin
      OK := True;
      if CID = Broadcast_CID and then Tag = CMD_INIT then
         declare
            Init_Resp : Bytes (0 .. 16) := (others => 0);
         begin
            Init_Resp (0 .. 7) := Report (7 .. 14);
            Write_BE32 (Init_Resp, 8, Auth_CID);
            Init_Resp (12) := 2;
            Init_Resp (13) := 5;
            Init_Resp (14) := 7;
            Init_Resp (15) := 1;
            Init_Resp (16) := CAP_WINK or CAP_CBOR;
            Queue_Response (Broadcast_CID, CMD_INIT, Init_Resp);
         end;
         return;
      end if;

      if not Reasm_State.Started then
         Init_Reassembler (Reasm_State, Auth_CID, CMD_CBOR);
      end if;

      Feed_Packet (Reasm_State, Reasm_Buf, Report, Outcome, KA_S, Err_C);
      if Outcome = Message_Complete then
         declare
            Len : constant Index := Reasm_State.Received;
         begin
            Init_Reassembler (Reasm_State, Auth_CID, CMD_CBOR);
            Handle_CTAP2 (Reasm_Buf (0 .. Len - 1));
         end;
      end if;
   end Mock_Send;

   procedure Mock_Recv (Report : out HID_Report; OK : out Boolean) is
   begin
      if RX_Head > RX_Count then
         Report := (others => 0);
         OK := False;
         return;
      end if;
      Report := RX_Queue (RX_Head);
      RX_Head := RX_Head + 1;
      OK := True;
   end Mock_Recv;

   procedure On_KA (State : in Keepalive_Status) is
   begin
      if State = UP_Needed then
         UP_Keepalives_Seen := UP_Keepalives_Seen + 1;
      end if;
   end On_KA;

   ---------------------------------------------------------------------------
   --  End-to-End Test Sequence
   ---------------------------------------------------------------------------

   Ch      : Channel;
   Ops     : constant Crypto_Ops := Test_Crypto.Make_Ops;
   Nonce   : constant Bytes_8 := (1, 2, 3, 4, 5, 6, 7, 8);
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
   SSH_Buf : Bytes (0 .. 255);
   SSH_Len : Index;
   OK      : Boolean;
begin
   Test_Crypto.Self_Test;
   Check (True, "FIPS 180-4 SHA-256 & FIPS 197 AES-256 self-tests");

   Init_Reassembler (Reasm_State, Auth_CID, CMD_CBOR);
   Ch :=
     (Send_Report       => Mock_Send'Unrestricted_Access,
      Recv_Report       => Mock_Recv'Unrestricted_Access,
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

   --  1. CTAPHID_INIT
   Init (Ch, Nonce, Res);
   Check (Res = Success and then Ch.CID = Auth_CID, "CTAPHID_INIT allocated channel");

   --  2. CTAP2 GetInfo
   Get_Info (Ch, Info, Res);
   Check (Res = Success and then Info.Valid, "GetInfo succeeded");
   Check (Info.Has_U2F_V2 and then Info.Has_FIDO_2_0 and then Info.Has_FIDO_2_1,
          "GetInfo versions parsed");
   Check (Info.Ext_HMAC_Secret and then Info.Ext_Cred_Protect, "GetInfo extensions parsed");
   Check (Info.AAGUID = Auth_AAGUID, "GetInfo AAGUID exact");
   Check (Info.Opt_RK = Opt_True and then Info.Opt_Client_PIN = Opt_True
          and then Info.Opt_Cred_Mgmt = Opt_True and then Info.Opt_UP = Opt_True
          and then Info.Opt_UV = Opt_False, "GetInfo options exact");
   Check (Info.Max_Msg_Size = 1200 and then Info.Supports_PIN_V1 and then Info.Supports_PIN_V2
          and then Preferred_PIN_Protocol (Info) = PIN_Proto_V2, "GetInfo PIN protocols & maxMsgSize");
   Check (Info.Firmware_Version = 16#0005_0701#, "GetInfo firmwareVersion");
   Check (Info.Has_Algorithms
          and then Info.Supports_ML_DSA_65 and then Info.Supports_ML_DSA_87
          and then Info.Supports_Ed25519 and then Info.Supports_ES384
          and then Info.Supports_ES256 and then not Info.Supports_ML_DSA_44,
          "GetInfo algorithms (0x0A) parsed PQC + ES384 + classical");

   --  3. ClientPIN: Retries, Protocol v1 (wrong PIN + valid PIN), Protocol v2 with permissions
   Get_PIN_Retries (Ch, PIN_Proto_V2, Retries, Pwr_Cyc, Res);
   Check (Res = Success and then Retries = 8 and then not Pwr_Cyc, "Get_PIN_Retries exact");

   Copy_ASCII (Auth_PIN, PIN_OK);
   Copy_ASCII ("999999", PIN_Bad);
   Copy_ASCII ("ssh:", RP_SSH);

   Get_PIN_Token (Ch, Ops, PIN_Proto_V1, PIN_Bad, Tok_V1, Res);
   Check (Res = CTAP2_PIN_Invalid and then Token_Zeroized (Tok_V1),
          "ClientPIN v1 wrong PIN rejected & token zeroized");

   Get_PIN_Token (Ch, Ops, PIN_Proto_V1, PIN_OK, Tok_V1, Res);
   Check (Res = Success and then Valid_PIN_Token (Tok_V1) and then Tok_V1.Len = 16
          and then Tok_V1.Data (0 .. 15) = Auth_Token_V1 (0 .. 15),
          "ClientPIN v1 getPinToken decrypted exact 16B token");

   Get_PIN_Token_With_Permissions
     (Ch, Ops, PIN_Proto_V2, PIN_OK, Perm_CM or Perm_GA or Perm_MC, RP_SSH, Tok_V2, Res);
   Check (Res = Success and then Valid_PIN_Token (Tok_V2) and then Tok_V2.Len = 32
          and then Tok_V2.Data = Auth_Token_V2
          and then Last_Perms_Seen = U64 (Perm_CM or Perm_GA or Perm_MC)
          and then Last_RP_Bind_Len = 4
          and then Matches_ASCII_At (Last_RP_Bind, 0, "ssh:"),
          "ClientPIN v2 getPinUvAuthTokenUsingPinWithPermissions exact");

   --  4. CredentialManagement (standard 0x0A + preview 0x41) enumerating "ssh:" resident keys
   Get_Creds_Metadata (Ch, Ops, Tok_V2, False, Meta, Res);
   Check (Res = Success and then Meta.Existing_Count = 3 and then Meta.Remaining_Count = 22
          and then Last_CM_Cmd_Seen = CMD_Cred_Mgmt, "CredMgmt 0x0A metadata");

   Get_Creds_Metadata (Ch, Ops, Tok_V2, True, Meta, Res);
   Check (Res = Success and then Last_CM_Cmd_Seen = CMD_Cred_Mgmt_Preview,
          "CredMgmt 0x41 preview command byte");

   Enumerate_RPs_Begin (Ch, Ops, Tok_V2, False, RP1, Res);
   Check (Res = Success and then RP1.Total_RPs = 2
          and then RP1.RP_ID_Len = 4 and then Matches_ASCII_At (RP1.RP_ID, 0, "ssh:"),
          "Enumerate_RPs_Begin discovered ssh:");

   Enumerate_RPs_Next (Ch, False, RP2, Res);
   Check (Res = Success and then RP2.RP_ID_Len = 10
          and then Matches_ASCII_At (RP2.RP_ID, 0, "github.com"),
          "Enumerate_RPs_Next discovered github.com");

   Enumerate_Credentials_Begin (Ch, Ops, Tok_V2, False, RP1.RP_ID_Hash, Cred1, Res);
   Check (Res = Success and then Cred1.Total_Credentials = 2
          and then Valid_Ed25519_Key (Cred1.Public_Key)
          and then Cred1.Public_Key.X (0 .. 31) = SSH_Ed_Pub
          and then Cred1.User.Name_Len = 15
          and then Matches_ASCII_At (Cred1.User.Name, 0, "openssh-ed25519"),
          "Enumerate_Credentials_Begin extracted ssh: Ed25519 resident key");

   --  Assemble OpenSSH sk-ssh-ed25519@openssh.com public key blob from enumerated COSE key
   SSH.Encode_COSE_Pubkey_Blob (Cred1.Public_Key, RP_SSH, SSH_Buf, SSH_Len, OK);
   Check (OK and then SSH_Len = 74, "OpenSSH sk-ssh-ed25519 pubkey blob from CredMgmt");

   Enumerate_Credentials_Next (Ch, False, Cred2, Res);
   Check (Res = Success and then Valid_P256_Key (Cred2.Public_Key)
          and then Cred2.Public_Key.X (0 .. 31) = SSH_EC_X
          and then Cred2.Public_Key.Y (0 .. 31) = SSH_EC_Y,
          "Enumerate_Credentials_Next extracted ssh: ES256 resident key");

   --  5. MakeCredential: default PQC-first crypto-agile preference list,
   --     classical fallback, explicit ES384, ML-DSA-87, Ed25519, and ES256!
   MC_P.Client_Data_Hash := (others => 16#44#);
   Copy_ASCII_At ("ssh:", MC_P.RP_ID, 0);
   MC_P.RP_ID_Len := 4;
   MC_P.User_ID (0 .. 3) := (9, 8, 7, 6);
   MC_P.User_ID_Len := 4;
   Copy_ASCII_At ("doc@cubit", MC_P.User_Name, 0);
   MC_P.User_Name_Len := 9;
   MC_P.Resident_Key := True;
   MC_P.Enable_HMAC_Secret := True;

   --  5a. Default Make_Credential_Params uses Default_Agile_Algorithms
   --      [ML-DSA-65, ML-DSA-87, Ed25519, ES384, ES256]: negotiates ML-DSA-65 on PQC token!
   Check (MC_P.Algorithms = Default_Agile_Algorithms, "Make_Credential_Params defaults to PQC-first");
   Make_Credential (Ch, Ops, MC_P, Tok_V2, MC_R, Res);
   Check (Res = Success and then MC_R.Valid and then MC_R.HMAC_Secret_Enabled
          and then Valid_ML_DSA_Key (MC_R.Auth.Public_Key)
          and then MC_R.Auth.Public_Key.Alg = -49
          and then MC_R.Auth.Public_Key.Pub_Len = ML_DSA_65_Pub_Len
          and then MC_R.Auth.Public_Key.Pub (0 .. ML_DSA_65_Pub_Len - 1) = ML65_Pub
          and then UP_Keepalives_Seen = 1,
          "MakeCredential default agile list negotiated ML-DSA-65 (1952B) + hmac-secret");

   --  5b. Same default PQC-first list against classical-only authenticator falls back to Ed25519!
   Mock_Supports_PQC := False;
   Make_Credential (Ch, Ops, MC_P, Tok_V2, MC_R, Res);
   Check (Res = Success and then MC_R.Valid and then MC_R.HMAC_Secret_Enabled
          and then Valid_Ed25519_Key (MC_R.Auth.Public_Key)
          and then MC_R.Auth.Public_Key.X (0 .. 31) = SSH_Ed_Pub,
          "MakeCredential default agile list fell back cleanly to Ed25519");
   Mock_Supports_PQC := True;

   --  5c. Explicit ML-DSA-87 (2592B pubkey across ~46 CTAPHID packets)
   MC_P.Algorithms := Single_Algorithm (COSE_ML_DSA_87);
   Make_Credential (Ch, Ops, MC_P, Tok_V2, MC_R, Res);
   Check (Res = Success and then Valid_ML_DSA_Key (MC_R.Auth.Public_Key)
          and then MC_R.Auth.Public_Key.Alg = -50
          and then MC_R.Auth.Public_Key.Pub_Len = ML_DSA_87_Pub_Len
          and then MC_R.Auth.Public_Key.Pub (0 .. ML_DSA_87_Pub_Len - 1) = ML87_Pub,
          "MakeCredential ML-DSA-87 (2592B pubkey over multi-packet CTAPHID)");

   --  5d. Explicit ES384 (P-384, 48B X/Y)
   MC_P.Algorithms := Single_Algorithm (COSE_ES384);
   MC_P.Enable_HMAC_Secret := False;
   Make_Credential (Ch, Ops, MC_P, Tok_V2, MC_R, Res);
   Check (Res = Success and then Valid_P384_Key (MC_R.Auth.Public_Key)
          and then MC_R.Auth.Public_Key.X = P384_X
          and then MC_R.Auth.Public_Key.Y = P384_Y,
          "MakeCredential ES384 P-384 (48B coordinates)");

   --  5e. Explicit ES256 WebAuthn passkey with PIN v1
   Copy_ASCII_At ("github.com", MC_P.RP_ID, 0);
   MC_P.RP_ID_Len := 10;
   MC_P.Algorithms := Single_Algorithm (COSE_ES256);
   Make_Credential (Ch, Ops, MC_P, Tok_V1, MC_R, Res);
   Check (Res = Success and then Valid_P256_Key (MC_R.Auth.Public_Key)
          and then not MC_R.HMAC_Secret_Enabled,
          "MakeCredential WebAuthn ES256 with PIN v1");

   --  6. GetAssertion: SSH Ed25519 + 2-salt hmac-secret v2 + OpenSSH wire signature blob
   declare
      Salt1  : constant Bytes_32 := (others => 16#1A#);
      Salt2  : constant Bytes_32 := (others => 16#2B#);
      Exp_O1 : Bytes_32;
      Exp_O2 : Bytes_32;
   begin
      Test_Crypto.HMAC_SHA256 (HMAC_Secret_K, Salt1, Exp_O1, OK);
      Test_Crypto.HMAC_SHA256 (HMAC_Secret_K, Salt2, Exp_O2, OK);

      Copy_ASCII_At ("ssh:", GA_P.RP_ID, 0);
      GA_P.RP_ID_Len := 4;
      GA_P.Client_Data_Hash := (others => 16#55#);
      GA_P.Has_Allow_Cred := False;
      GA_P.HMAC_Secret :=
        (Enabled => True, Proto => PIN_Proto_V2,
         Salt1 => Salt1, Has_Salt2 => True, Salt2 => Salt2);

      Get_Assertion (Ch, Ops, GA_P, Tok_V2, GA_R, Res);
      Check (Res = Success and then GA_R.Valid and then GA_R.Signature_Len = 64
             and then GA_R.Signature (0 .. 63) = SSH_Ed_Sig
             and then GA_R.Auth.Sign_Count = 16#0000_002A#
             and then GA_R.Num_Credentials = 2
             and then GA_R.Has_HMAC_Secret and then GA_R.Has_HMAC_Output2
             and then GA_R.HMAC_Output1 = Exp_O1 and then GA_R.HMAC_Output2 = Exp_O2,
             "GetAssertion SSH Ed25519 + 2-salt hmac-secret v2 exact");

      SSH.Encode_Ed25519_Sig_Blob
        (GA_R.Signature (0 .. 63), GA_R.Auth.Flags.Raw, GA_R.Auth.Sign_Count,
         SSH_Buf, SSH_Len, OK);
      Check (OK and then SSH_Len = 103, "OpenSSH sk-ssh-ed25519 sig blob from GetAssertion");

      Wipe_Assertion_Secrets (GA_R);
      Check (not GA_R.Has_HMAC_Secret and then GA_R.HMAC_Output1 = (Bytes_32'Range => 0),
             "Wipe_Assertion_Secrets zeroized outputs");
   end;

   --  7. GetNextAssertion for second resident SSH key (ES256 DER -> OpenSSH sig blob)
   Get_Next_Assertion (Ch, GA_R2, Res);
   Check (Res = Success and then GA_R2.Signature_Len = 70
          and then GA_R2.Auth.Sign_Count = 16#0000_002B#,
          "GetNextAssertion retrieved second resident SSH key");
   SSH.Encode_ECDSA_P256_Sig_Blob
     (GA_R2.Signature (0 .. GA_R2.Signature_Len - 1),
      GA_R2.Auth.Flags.Raw, GA_R2.Auth.Sign_Count, SSH_Buf, SSH_Len, OK);
   Check (OK and then SSH_Len > 57, "OpenSSH sk-ecdsa-sha2-nistp256 sig blob from GetNextAssertion");

   --  8. WebAuthn GetAssertion ("github.com") with allowList & PIN token v1
   Copy_ASCII_At ("github.com", GA_P.RP_ID, 0);
   GA_P.RP_ID_Len := 10;
   GA_P.Has_Allow_Cred := True;
   GA_P.Allow_Cred_ID (0 .. 15) := (others => 16#C1#);
   GA_P.Allow_Cred_ID_Len := 16;
   GA_P.HMAC_Secret := No_HMAC_Secret;

   Get_Assertion (Ch, Ops, GA_P, Tok_V1, GA_R, Res);
   Check (Res = Success and then GA_R.Auth.Sign_Count = 7
          and then GA_R.Signature_Len = 70
          and then GA_R.Signature (0 .. 69) = Web_DER_Sig,
          "GetAssertion WebAuthn github.com ES256 with allowList");

   --  8b. GetAssertion returning full multi-KB ML-DSA-65 (3309B, 57 HID packets)
   --      and ML-DSA-87 (4627B, 79 HID packets) signatures!
   Copy_ASCII_At ("pqc65.test", GA_P.RP_ID, 0);
   GA_P.RP_ID_Len := 10;
   GA_P.Has_Allow_Cred := False;
   Get_Assertion (Ch, Ops, GA_P, Tok_V2, GA_R, Res);
   Check (Res = Success and then GA_R.Signature_Len = ML_DSA_65_Sig_Len
          and then GA_R.Signature (0 .. ML_DSA_65_Sig_Len - 1) = ML65_Sig,
          "GetAssertion full 3309B ML-DSA-65 signature over 57 CTAPHID packets");

   Copy_ASCII_At ("pqc87.test", GA_P.RP_ID, 0);
   GA_P.RP_ID_Len := 10;
   Get_Assertion (Ch, Ops, GA_P, Tok_V2, GA_R, Res);
   Check (Res = Success and then GA_R.Signature_Len = ML_DSA_87_Sig_Len
          and then GA_R.Signature (0 .. ML_DSA_87_Sig_Len - 1) = ML87_Sig,
          "GetAssertion full 4627B ML-DSA-87 signature over 79 CTAPHID packets");

   --  9. Wipe tokens cleanly
   Wipe_PIN_Token (Tok_V1);
   Wipe_PIN_Token (Tok_V2);
   Check (Token_Zeroized (Tok_V1) and then Token_Zeroized (Tok_V2), "PIN tokens zeroized");

   Ada.Text_IO.Put_Line ("test_ctap2_mock: ALL" & Natural'Image (Passed) & " checks PASSED");
end Test_CTAP2_Mock;
