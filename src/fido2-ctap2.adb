with FIDO2.CBOR;

package body FIDO2.CTAP2 with
  SPARK_Mode => On
is
   --  ClientPIN subcommands.
   Sub_Get_PIN_Retries        : constant U64 := 16#01#;
   Sub_Get_Key_Agreement      : constant U64 := 16#02#;
   Sub_Get_PIN_Token          : constant U64 := 16#05#;
   Sub_Get_PIN_Token_Perms    : constant U64 := 16#09#;

   --  CredentialManagement subcommands.
   Sub_CM_Get_Metadata        : constant Byte := 16#01#;
   Sub_CM_Enum_RPs_Begin      : constant Byte := 16#02#;
   Sub_CM_Enum_RPs_Next       : constant Byte := 16#03#;
   Sub_CM_Enum_Creds_Begin    : constant Byte := 16#04#;
   Sub_CM_Enum_Creds_Next     : constant Byte := 16#05#;

   ---------------------------------------------------------------------------
   --  Internal Helper Specifications
   ---------------------------------------------------------------------------

   procedure CTAP2_Transact
     (Ch       : in  CTAPHID.Channel;
      Request  : in  Bytes;
      Resp     : out Bytes;
      Resp_Len : out Index;
      Result   : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch)
             and then Request'First = 0
             and then Request'Length in 1 .. Max_CTAP_Msg
             and then Resp'First = 0
             and then Resp'Length in 1 .. Max_CTAP_Msg,
     Post => Resp_Len <= Index (Resp'Length)
             and then (if Result = Success then Resp_Len >= 1 else Resp_Len = 0);

   procedure Derive_Shared_Keys
     (Ops      : in  Crypto_Ops;
      Proto    : in  PIN_Protocol;
      Shared_X : in  Bytes_32;
      AES_Key  : out Bytes_32;
      HMAC_Key : out Bytes_32;
      OK       : out Boolean)
   with
     Pre => Crypto_Ready (Ops);

   procedure Proto_Encrypt
     (Ops      : in  Crypto_Ops;
      Proto    : in  PIN_Protocol;
      AES_Key  : in  Bytes_32;
      Plain    : in  Bytes;
      Cipher   : out Bytes;
      Ciph_Len : out Index;
      OK       : out Boolean)
   with
     Pre  => Crypto_Ready (Ops)
             and then Plain'First = 0
             and then Plain'Length in 16 | 32 | 64
             and then Cipher'First = 0
             and then Cipher'Length = 80,
     Post => Ciph_Len <= 80
             and then (if OK then
                         Ciph_Len = Index (Plain'Length) +
                           (if Proto = PIN_Proto_V2 then 16 else 0)
                       else
                         Ciph_Len = 0);

   procedure Proto_Decrypt
     (Ops       : in  Crypto_Ops;
      Proto     : in  PIN_Protocol;
      AES_Key   : in  Bytes_32;
      Cipher    : in  Bytes;
      Plain     : out Bytes;
      Plain_Len : out Index;
      OK        : out Boolean)
   with
     Pre  => Crypto_Ready (Ops)
             and then Cipher'First = 0
             and then Cipher'Length <= 80
             and then Plain'First = 0
             and then Plain'Length = 64,
     Post => Plain_Len <= 64
             and then (if OK then Plain_Len in 16 | 32 | 64 else Plain_Len = 0);

   procedure Proto_Authenticate
     (Ops       : in  Crypto_Ops;
      Proto     : in  PIN_Protocol;
      Key       : in  Bytes;
      Message   : in  Bytes;
      Param     : out Bytes_32;
      Param_Len : out Index;
      OK        : out Boolean)
   with
     Pre  => Crypto_Ready (Ops)
             and then Key'Length in 16 | 32
             and then Message'Length <= Max_Auth_Msg_Len,
     Post => (if OK then
                Param_Len = (if Proto = PIN_Proto_V1 then 16 else 32)
              else
                Param_Len = 0 and then (for all B of Param => B = 0));

   procedure Parse_User_Map
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      User  :    out User_Entity;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Max_CTAP_Msg
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old and then Pos <= Limit
             and then (if OK then User.Present else not User.Present);

   procedure Parse_Cred_Descriptor
     (Buf      : in     Bytes;
      Pos      : in out Index;
      Limit    : in     Index;
      Cred_ID  :    out Auth_Data.Cred_ID_Buf;
      Cred_Len :    out Index;
      OK       :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Max_CTAP_Msg
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old and then Pos <= Limit
             and then (if OK then Cred_Len in 1 .. Auth_Data.Max_Cred_ID_Len else Cred_Len = 0);

   procedure Parse_RP_Map
     (Buf      : in     Bytes;
      Pos      : in out Index;
      Limit    : in     Index;
      RP_ID    :    out Bytes;
      ID_Len   :    out Index;
      RP_Name  :    out Bytes;
      Name_Len :    out Index;
      OK       :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Max_CTAP_Msg
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length)
             and then RP_ID'First = 0 and then RP_ID'Length = Max_RP_ID_Len
             and then RP_Name'First = 0 and then RP_Name'Length = Max_Name_Len,
     Post => Pos >= Pos'Old and then Pos <= Limit
             and then ID_Len <= Max_RP_ID_Len
             and then Name_Len <= Max_Name_Len
             and then (if OK then ID_Len in 1 .. Max_RP_ID_Len else ID_Len = 0 and then Name_Len = 0);

   procedure Parse_RP_Response
     (Buf    : in  Bytes;
      Limit  : in  Index;
      RP     : out RP_Entry;
      Result : out Status)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Max_CTAP_Msg
             and then Limit >= 1
             and then Limit <= Index (Buf'Length),
     Post => (if Result = Success then
                RP.Valid and then RP.RP_ID_Len in 1 .. Max_RP_ID_Len
              else
                not RP.Valid and then RP.RP_ID_Len = 0);

   procedure Parse_Cred_Response
     (Buf    : in  Bytes;
      Limit  : in  Index;
      Cred   : out Credential_Entry;
      Result : out Status)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Max_CTAP_Msg
             and then Limit >= 1
             and then Limit <= Index (Buf'Length),
     Post => (if Result = Success then
                Cred.Valid
                and then Cred.Cred_ID_Len in 1 .. Auth_Data.Max_Cred_ID_Len
                and then Valid_COSE_Key (Cred.Public_Key)
              else
                not Cred.Valid and then Cred.Cred_ID_Len = 0);

   procedure Do_Get_PIN_Token
     (Ch          : in  CTAPHID.Channel;
      Ops         : in  Crypto_Ops;
      Proto       : in  PIN_Protocol;
      PIN         : in  Bytes;
      Use_Perms   : in  Boolean;
      Permissions : in  Byte;
      RP_ID       : in  Bytes;
      Token       : out PIN_Token;
      Result      : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch)
             and then Crypto_Ready (Ops)
             and then PIN'Length in 4 .. 63
             and then (if Use_Perms then Permissions /= 0)
             and then RP_ID'Length <= Max_RP_ID_Len,
     Post => (if Result = Success then
                Valid_PIN_Token (Token)
                and then Token.Protocol = Proto
                and then (if Use_Perms then Token.Permissions = Permissions)
              else
                Token_Zeroized (Token));

   procedure Parse_Extension_HMAC_Bool
     (Auth_Bytes : in  Bytes;
      Ext_Off    : in  Index;
      Ext_Len    : in  Index;
      Found      : out Boolean;
      Enabled    : out Boolean)
   with
     Pre => Auth_Bytes'First = 0
            and then Auth_Bytes'Length <= Max_CTAP_Msg
            and then Ext_Off <= Index (Auth_Bytes'Length)
            and then Ext_Len <= Index (Auth_Bytes'Length) - Ext_Off;

   procedure Parse_Extension_HMAC_Bytes
     (Auth_Bytes : in  Bytes;
      Ext_Off    : in  Index;
      Ext_Len    : in  Index;
      Out_Buf    : out Bytes;
      Out_Len    : out Index;
      Found      : out Boolean)
   with
     Pre  => Auth_Bytes'First = 0
             and then Auth_Bytes'Length <= Max_CTAP_Msg
             and then Ext_Off <= Index (Auth_Bytes'Length)
             and then Ext_Len <= Index (Auth_Bytes'Length) - Ext_Off
             and then Out_Buf'First = 0
             and then Out_Buf'Length = 80,
     Post => Out_Len <= 80 and then (if not Found then Out_Len = 0);

   procedure Parse_Make_Credential_Response
     (Raw_Resp : in  Bytes;
      Raw_Len  : in  Index;
      Resp     : out Make_Credential_Response;
      Result   : out Status)
   with
     Pre  => Raw_Resp'First = 0
             and then Raw_Resp'Length = Max_CTAP_Msg
             and then Raw_Len in 1 .. Max_CTAP_Msg,
     Post => (if Result = Success then
                Resp.Valid
                and then Resp.Auth.Valid
                and then Resp.Auth.Has_Attested
                and then Valid_COSE_Key (Resp.Auth.Public_Key)
              else
                not Resp.Valid);

   procedure Encode_Get_Assertion_Request
     (Params       : in  Get_Assertion_Params;
      Token        : in  PIN_Token;
      Auth_Param   : in  Bytes_32;
      Auth_Len     : in  Index;
      HS_Active    : in  Boolean;
      HS_Pub_X     : in  Bytes_32;
      HS_Pub_Y     : in  Bytes_32;
      Salt_Enc     : in  Bytes;
      Salt_Enc_Len : in  Index;
      Salt_Auth    : in  Bytes_32;
      Salt_Auth_Ln : in  Index;
      Req          : out Bytes;
      Req_Len      : out Index;
      OK           : out Boolean)
   with
     Pre  => Params.RP_ID_Len in 1 .. Max_RP_ID_Len
             and then (if Params.Has_Allow_Cred then
                         Params.Allow_Cred_ID_Len in 1 .. Auth_Data.Max_Cred_ID_Len)
             and then (if Token.Valid then Auth_Len in 16 | 32)
             and then Salt_Enc'First = 0
             and then Salt_Enc'Length = 80
             and then (if HS_Active then
                         Salt_Enc_Len in 1 .. 80 and then Salt_Auth_Ln in 16 | 32)
             and then Req'First = 0
             and then Req'Length = Max_CTAP_Req,
     Post => Req_Len <= Max_CTAP_Req
             and then (if OK then Req_Len >= 1 else Req_Len = 0);

   procedure Parse_Assertion_Response
     (Buf          : in  Bytes;
      Limit        : in  Index;
      Ops          : in  Crypto_Ops;
      Has_HMAC_Key : in  Boolean;
      HMAC_Proto   : in  PIN_Protocol;
      HMAC_AES_Key : in  Bytes_32;
      Resp         : out Get_Assertion_Response;
      Result       : out Status)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Max_CTAP_Msg
             and then Limit >= 1
             and then Limit <= Index (Buf'Length)
             and then (if Has_HMAC_Key then Crypto_Ready (Ops)),
     Post => (if Result = Success then
                Resp.Valid
                and then Resp.Auth.Valid
                and then Resp.Signature_Len in 1 .. Max_Sig_Len
              else
                not Resp.Valid
                and then Resp.Signature_Len = 0
                and then (for all B of Resp.HMAC_Output1 => B = 0)
                and then (for all B of Resp.HMAC_Output2 => B = 0));

   ---------------------------------------------------------------------------
   --  Internal Helper Bodies
   ---------------------------------------------------------------------------

   procedure CTAP2_Transact
     (Ch       : in  CTAPHID.Channel;
      Request  : in  Bytes;
      Resp     : out Bytes;
      Resp_Len : out Index;
      Result   : out Status)
   is
      HID_Res : Status;
      Len     : Index;
   begin
      Resp_Len := 0;

      CTAPHID.CBOR_Exchange (Ch, Request, Resp, Len, HID_Res);
      if HID_Res /= Success then
         Result := HID_Res;
         return;
      end if;

      if Len < 1 then
         Result := Malformed_Response;
         return;
      end if;

      if Resp (0) /= 16#00# then
         Result := Map_CTAP2_Status (Resp (0));
         return;
      end if;

      Resp_Len := Len;
      Result := Success;
   end CTAP2_Transact;

   procedure Derive_Shared_Keys
     (Ops      : in  Crypto_Ops;
      Proto    : in  PIN_Protocol;
      Shared_X : in  Bytes_32;
      AES_Key  : out Bytes_32;
      HMAC_Key : out Bytes_32;
      OK       : out Boolean)
   is
      Zero_Salt : constant Bytes_32 := (others => 0);
      Info_HMAC : Bytes (0 .. 13);
      Info_AES  : Bytes (0 .. 12);
      Step      : Boolean;
   begin
      AES_Key := (others => 0);
      HMAC_Key := (others => 0);
      OK := False;

      if Proto = PIN_Proto_V1 then
         Ops.SHA256.all (Shared_X, AES_Key, Step);
         if not Step then
            AES_Key := (others => 0);
            return;
         end if;
         HMAC_Key := AES_Key;
         OK := True;
      else
         Copy_ASCII ("CTAP2 HMAC key", Info_HMAC);
         Copy_ASCII ("CTAP2 AES key", Info_AES);

         Ops.HKDF_SHA256.all (Zero_Salt, Shared_X, Info_HMAC, HMAC_Key, Step);
         if not Step then
            HMAC_Key := (others => 0);
            return;
         end if;

         Ops.HKDF_SHA256.all (Zero_Salt, Shared_X, Info_AES, AES_Key, Step);
         if not Step then
            AES_Key := (others => 0);
            HMAC_Key := (others => 0);
            return;
         end if;
         OK := True;
      end if;
   end Derive_Shared_Keys;

   procedure Proto_Encrypt
     (Ops      : in  Crypto_Ops;
      Proto    : in  PIN_Protocol;
      AES_Key  : in  Bytes_32;
      Plain    : in  Bytes;
      Cipher   : out Bytes;
      Ciph_Len : out Index;
      OK       : out Boolean)
   is
      PLen    : constant Index := Index (Plain'Length);
      IV      : Bytes_16 := (others => 0);
      Step    : Boolean;
   begin
      Cipher := (others => 0);
      Ciph_Len := 0;
      OK := False;

      if Proto = PIN_Proto_V1 then
         Ops.AES_256_CBC_Encrypt.all (AES_Key, IV, Plain, Cipher (0 .. PLen - 1), Step);
         if not Step then
            Cipher := (others => 0);
            return;
         end if;
         Ciph_Len := PLen;
         OK := True;
      else
         Ops.Random_Bytes.all (IV, Step);
         if not Step then
            return;
         end if;
         Cipher (0 .. 15) := IV;
         Ops.AES_256_CBC_Encrypt.all (AES_Key, IV, Plain, Cipher (16 .. 16 + PLen - 1), Step);
         if not Step then
            Cipher := (others => 0);
            return;
         end if;
         Ciph_Len := 16 + PLen;
         OK := True;
      end if;
   end Proto_Encrypt;

   procedure Proto_Decrypt
     (Ops       : in  Crypto_Ops;
      Proto     : in  PIN_Protocol;
      AES_Key   : in  Bytes_32;
      Cipher    : in  Bytes;
      Plain     : out Bytes;
      Plain_Len : out Index;
      OK        : out Boolean)
   is
      CLen    : constant Index := Index (Cipher'Length);
      Zero_IV : constant Bytes_16 := (others => 0);
      Step    : Boolean;
   begin
      Plain := (others => 0);
      Plain_Len := 0;
      OK := False;

      if Proto = PIN_Proto_V1 then
         if CLen /= 16 and then CLen /= 32 and then CLen /= 64 then
            return;
         end if;
         Ops.AES_256_CBC_Decrypt.all (AES_Key, Zero_IV, Cipher, Plain (0 .. CLen - 1), Step);
         if not Step then
            Plain := (others => 0);
            return;
         end if;
         Plain_Len := CLen;
         OK := True;
      else
         if CLen /= 32 and then CLen /= 48 and then CLen /= 80 then
            return;
         end if;
         declare
            IV   : constant Bytes_16 := Cipher (0 .. 15);
            PLen : constant Index := CLen - 16;
         begin
            Ops.AES_256_CBC_Decrypt.all
              (AES_Key, IV, Cipher (16 .. CLen - 1), Plain (0 .. PLen - 1), Step);
            if not Step then
               Plain := (others => 0);
               return;
            end if;
            Plain_Len := PLen;
            OK := True;
         end;
      end if;
   end Proto_Decrypt;

   procedure Proto_Authenticate
     (Ops       : in  Crypto_Ops;
      Proto     : in  PIN_Protocol;
      Key       : in  Bytes;
      Message   : in  Bytes;
      Param     : out Bytes_32;
      Param_Len : out Index;
      OK        : out Boolean)
   is
      Tag  : Bytes_32;
      Step : Boolean;
   begin
      Param := (others => 0);
      Param_Len := 0;
      OK := False;

      Ops.HMAC_SHA256.all (Key, Message, Tag, Step);
      if not Step then
         return;
      end if;

      if Proto = PIN_Proto_V1 then
         Param (0 .. 15) := Tag (0 .. 15);
         Param_Len := 16;
      else
         Param := Tag;
         Param_Len := 32;
      end if;
      OK := True;
   end Proto_Authenticate;

   procedure Parse_User_Map
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      User  :    out User_Entity;
      OK    :    out Boolean)
   is
      Saved : constant Index := Pos;
      Cur   : Index := Pos;
      Pairs : Index;
      K_Off : Index;
      K_Len : Index;
      V_Off : Index;
      V_Len : Index;
      Step  : Boolean;
   begin
      User := Empty_User_Entity;
      OK := False;

      CBOR.Decode_Map_Header (Buf, Cur, Limit, Pairs, Step);
      if not Step then
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Cur >= Saved and then Cur <= Limit);
         CBOR.Decode_Text (Buf, Cur, Limit, K_Off, K_Len, Step);
         if not Step then
            User := Empty_User_Entity;
            return;
         end if;

         if K_Len = 2 and then Matches_ASCII_At (Buf, K_Off, "id") then
            CBOR.Decode_Bytes (Buf, Cur, Limit, V_Off, V_Len, Step);
            if not Step or else V_Len > Max_User_ID_Len then
               User := Empty_User_Entity;
               return;
            end if;
            User.ID_Len := V_Len;
            if V_Len > 0 then
               User.ID (0 .. V_Len - 1) := Buf (V_Off .. V_Off + V_Len - 1);
            end if;
         elsif K_Len = 4 and then Matches_ASCII_At (Buf, K_Off, "name") then
            CBOR.Decode_Text (Buf, Cur, Limit, V_Off, V_Len, Step);
            if not Step then
               User := Empty_User_Entity;
               return;
            end if;
            if V_Len <= Max_Name_Len then
               User.Name_Len := V_Len;
               if V_Len > 0 then
                  User.Name (0 .. V_Len - 1) := Buf (V_Off .. V_Off + V_Len - 1);
               end if;
            end if;
         elsif K_Len = 11 and then Matches_ASCII_At (Buf, K_Off, "displayName") then
            CBOR.Decode_Text (Buf, Cur, Limit, V_Off, V_Len, Step);
            if not Step then
               User := Empty_User_Entity;
               return;
            end if;
            if V_Len <= Max_Name_Len then
               User.Display_Name_Len := V_Len;
               if V_Len > 0 then
                  User.Display_Name (0 .. V_Len - 1) := Buf (V_Off .. V_Off + V_Len - 1);
               end if;
            end if;
         else
            CBOR.Skip_Item (Buf, Cur, Limit, Step);
            if not Step then
               User := Empty_User_Entity;
               return;
            end if;
         end if;
      end loop;

      User.Present := True;
      Pos := Cur;
      OK := True;
   end Parse_User_Map;

   procedure Parse_Cred_Descriptor
     (Buf      : in     Bytes;
      Pos      : in out Index;
      Limit    : in     Index;
      Cred_ID  :    out Auth_Data.Cred_ID_Buf;
      Cred_Len :    out Index;
      OK       :    out Boolean)
   is
      Saved  : constant Index := Pos;
      Cur    : Index := Pos;
      Pairs  : Index;
      K_Off  : Index;
      K_Len  : Index;
      V_Off  : Index;
      V_Len  : Index;
      Has_ID : Boolean := False;
      Step   : Boolean;
   begin
      Cred_ID := (others => 0);
      Cred_Len := 0;
      OK := False;

      CBOR.Decode_Map_Header (Buf, Cur, Limit, Pairs, Step);
      if not Step then
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Cur >= Saved and then Cur <= Limit);
         pragma Loop_Invariant
           (if Has_ID then Cred_Len in 1 .. Auth_Data.Max_Cred_ID_Len else Cred_Len = 0);

         CBOR.Decode_Text (Buf, Cur, Limit, K_Off, K_Len, Step);
         if not Step then
            Cred_ID := (others => 0);
            Cred_Len := 0;
            return;
         end if;

         if K_Len = 2 and then Matches_ASCII_At (Buf, K_Off, "id") then
            CBOR.Decode_Bytes (Buf, Cur, Limit, V_Off, V_Len, Step);
            if not Step or else V_Len < 1 or else V_Len > Auth_Data.Max_Cred_ID_Len then
               Cred_ID := (others => 0);
               Cred_Len := 0;
               return;
            end if;
            Cred_ID (0 .. V_Len - 1) := Buf (V_Off .. V_Off + V_Len - 1);
            Cred_Len := V_Len;
            Has_ID := True;
         else
            CBOR.Skip_Item (Buf, Cur, Limit, Step);
            if not Step then
               Cred_ID := (others => 0);
               Cred_Len := 0;
               return;
            end if;
         end if;
      end loop;

      if not Has_ID then
         return;
      end if;

      Pos := Cur;
      OK := True;
   end Parse_Cred_Descriptor;

   procedure Parse_RP_Map
     (Buf      : in     Bytes;
      Pos      : in out Index;
      Limit    : in     Index;
      RP_ID    :    out Bytes;
      ID_Len   :    out Index;
      RP_Name  :    out Bytes;
      Name_Len :    out Index;
      OK       :    out Boolean)
   is
      Saved  : constant Index := Pos;
      Cur    : Index := Pos;
      Pairs  : Index;
      K_Off  : Index;
      K_Len  : Index;
      V_Off  : Index;
      V_Len  : Index;
      Has_ID : Boolean := False;
      Step   : Boolean;
   begin
      RP_ID := (others => 0);
      ID_Len := 0;
      RP_Name := (others => 0);
      Name_Len := 0;
      OK := False;

      CBOR.Decode_Map_Header (Buf, Cur, Limit, Pairs, Step);
      if not Step then
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Cur >= Saved and then Cur <= Limit);
         pragma Loop_Invariant (if Has_ID then ID_Len in 1 .. Max_RP_ID_Len else ID_Len = 0);
         pragma Loop_Invariant (Name_Len <= Max_Name_Len);

         CBOR.Decode_Text (Buf, Cur, Limit, K_Off, K_Len, Step);
         if not Step then
            ID_Len := 0;
            Name_Len := 0;
            return;
         end if;

         if K_Len = 2 and then Matches_ASCII_At (Buf, K_Off, "id") then
            CBOR.Decode_Text (Buf, Cur, Limit, V_Off, V_Len, Step);
            if not Step or else V_Len < 1 or else V_Len > Max_RP_ID_Len then
               ID_Len := 0;
               Name_Len := 0;
               return;
            end if;
            RP_ID (0 .. V_Len - 1) := Buf (V_Off .. V_Off + V_Len - 1);
            ID_Len := V_Len;
            Has_ID := True;
         elsif K_Len = 4 and then Matches_ASCII_At (Buf, K_Off, "name") then
            CBOR.Decode_Text (Buf, Cur, Limit, V_Off, V_Len, Step);
            if not Step then
               ID_Len := 0;
               Name_Len := 0;
               return;
            end if;
            if V_Len <= Max_Name_Len then
               Name_Len := V_Len;
               if V_Len > 0 then
                  RP_Name (0 .. V_Len - 1) := Buf (V_Off .. V_Off + V_Len - 1);
               end if;
            end if;
         else
            CBOR.Skip_Item (Buf, Cur, Limit, Step);
            if not Step then
               ID_Len := 0;
               Name_Len := 0;
               return;
            end if;
         end if;
      end loop;

      if not Has_ID then
         Name_Len := 0;
         return;
      end if;

      Pos := Cur;
      OK := True;
   end Parse_RP_Map;

   ---------------------------------------------------------------------------
   --  GetInfo (0x04)
   ---------------------------------------------------------------------------

   procedure Get_Info
     (Ch     : in  CTAPHID.Channel;
      Info   : out Authenticator_Info;
      Result : out Status)
   is
      Req      : constant Bytes (0 .. 0) := (0 => CMD_Get_Info);
      Resp     : Bytes (0 .. Max_CTAP_Msg - 1);
      Resp_Len : Index;
      Pos      : Index := 1;
      Pairs    : Index;
      Key      : U64;
      Step     : Boolean;
      Has_Ver  : Boolean := False;
   begin
      Info := Default_Authenticator_Info;

      CTAP2_Transact (Ch, Req, Resp, Resp_Len, Result);
      if Result /= Success then
         return;
      end if;

      CBOR.Decode_Map_Header (Resp, Pos, Resp_Len, Pairs, Step);
      if not Step then
         Result := Invalid_CBOR;
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Pos <= Resp_Len);

         CBOR.Decode_Uint (Resp, Pos, Resp_Len, Key, Step);
         if not Step then
            Info := Default_Authenticator_Info;
            Result := Invalid_CBOR;
            return;
         end if;

         case Key is
            when 16#01# =>  --  versions (array of text)
               declare
                  Cnt  : Index;
                  Off  : Index;
                  Len  : Index;
               begin
                  CBOR.Decode_Array_Header (Resp, Pos, Resp_Len, Cnt, Step);
                  if not Step then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  for V in Index range 1 .. Cnt loop
                     pragma Loop_Invariant (Pos <= Resp_Len);
                     CBOR.Decode_Text (Resp, Pos, Resp_Len, Off, Len, Step);
                     if not Step then
                        Info := Default_Authenticator_Info;
                        Result := Invalid_CBOR;
                        return;
                     end if;
                     if Len = 6 and then Matches_ASCII_At (Resp, Off, "U2F_V2") then
                        Info.Has_U2F_V2 := True;
                     elsif Len = 8 and then Matches_ASCII_At (Resp, Off, "FIDO_2_0") then
                        Info.Has_FIDO_2_0 := True;
                     elsif Len = 12 and then Matches_ASCII_At (Resp, Off, "FIDO_2_1_PRE") then
                        Info.Has_FIDO_2_1_Pre := True;
                     elsif Len = 8 and then Matches_ASCII_At (Resp, Off, "FIDO_2_1") then
                        Info.Has_FIDO_2_1 := True;
                     end if;
                  end loop;
                  Has_Ver := (Cnt > 0);
               end;

            when 16#02# =>  --  extensions (array of text)
               declare
                  Cnt : Index;
                  Off : Index;
                  Len : Index;
               begin
                  CBOR.Decode_Array_Header (Resp, Pos, Resp_Len, Cnt, Step);
                  if not Step then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  for E in Index range 1 .. Cnt loop
                     pragma Loop_Invariant (Pos <= Resp_Len);
                     CBOR.Decode_Text (Resp, Pos, Resp_Len, Off, Len, Step);
                     if not Step then
                        Info := Default_Authenticator_Info;
                        Result := Invalid_CBOR;
                        return;
                     end if;
                     if Len = 11 and then Matches_ASCII_At (Resp, Off, "hmac-secret") then
                        Info.Ext_HMAC_Secret := True;
                     elsif Len = 11 and then Matches_ASCII_At (Resp, Off, "credProtect") then
                        Info.Ext_Cred_Protect := True;
                     elsif Len = 8 and then Matches_ASCII_At (Resp, Off, "credBlob") then
                        Info.Ext_Cred_Blob := True;
                     elsif Len = 12 and then Matches_ASCII_At (Resp, Off, "largeBlobKey") then
                        Info.Ext_Large_Blob_Key := True;
                     elsif Len = 12 and then Matches_ASCII_At (Resp, Off, "minPinLength") then
                        Info.Ext_Min_PIN_Length := True;
                     end if;
                  end loop;
               end;

            when 16#03# =>  --  aaguid (16-byte byte string)
               declare
                  Off : Index;
                  Len : Index;
               begin
                  CBOR.Decode_Bytes (Resp, Pos, Resp_Len, Off, Len, Step);
                  if not Step or else Len /= 16 then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  Info.AAGUID := Resp (Off .. Off + 15);
                  Info.Has_AAGUID := True;
               end;

            when 16#04# =>  --  options (map text -> bool)
               declare
                  Opt_Pairs : Index;
                  Off       : Index;
                  Len       : Index;
                  B_Val     : Boolean;
                  Opt       : Option_State;
               begin
                  CBOR.Decode_Map_Header (Resp, Pos, Resp_Len, Opt_Pairs, Step);
                  if not Step then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  for O in Index range 1 .. Opt_Pairs loop
                     pragma Loop_Invariant (Pos <= Resp_Len);
                     CBOR.Decode_Text (Resp, Pos, Resp_Len, Off, Len, Step);
                     if not Step then
                        Info := Default_Authenticator_Info;
                        Result := Invalid_CBOR;
                        return;
                     end if;
                     CBOR.Decode_Bool (Resp, Pos, Resp_Len, B_Val, Step);
                     if not Step then
                        Info := Default_Authenticator_Info;
                        Result := Invalid_CBOR;
                        return;
                     end if;
                     Opt := (if B_Val then Opt_True else Opt_False);

                     if Len = 4 and then Matches_ASCII_At (Resp, Off, "plat") then
                        Info.Opt_Plat := Opt;
                     elsif Len = 2 and then Matches_ASCII_At (Resp, Off, "rk") then
                        Info.Opt_RK := Opt;
                     elsif Len = 9 and then Matches_ASCII_At (Resp, Off, "clientPin") then
                        Info.Opt_Client_PIN := Opt;
                     elsif Len = 2 and then Matches_ASCII_At (Resp, Off, "up") then
                        Info.Opt_UP := Opt;
                     elsif Len = 2 and then Matches_ASCII_At (Resp, Off, "uv") then
                        Info.Opt_UV := Opt;
                     elsif Len = 14 and then Matches_ASCII_At (Resp, Off, "pinUvAuthToken") then
                        Info.Opt_PIN_UV_Auth_Token := Opt;
                     elsif Len = 8 and then Matches_ASCII_At (Resp, Off, "credMgmt") then
                        Info.Opt_Cred_Mgmt := Opt;
                     elsif Len = 21 and then Matches_ASCII_At (Resp, Off, "credentialMgmtPreview") then
                        Info.Opt_Cred_Mgmt_Preview := Opt;
                     end if;
                  end loop;
               end;

            when 16#05# =>  --  maxMsgSize
               declare
                  Val : U64;
               begin
                  CBOR.Decode_Uint (Resp, Pos, Resp_Len, Val, Step);
                  if not Step or else Val > U64 (U32'Last) then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  Info.Max_Msg_Size := U32 (Val);
               end;

            when 16#06# =>  --  pinUvAuthProtocols (array of uint)
               declare
                  Cnt : Index;
                  P   : U64;
               begin
                  CBOR.Decode_Array_Header (Resp, Pos, Resp_Len, Cnt, Step);
                  if not Step then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  for J in Index range 1 .. Cnt loop
                     pragma Loop_Invariant (Pos <= Resp_Len);
                     CBOR.Decode_Uint (Resp, Pos, Resp_Len, P, Step);
                     if not Step then
                        Info := Default_Authenticator_Info;
                        Result := Invalid_CBOR;
                        return;
                     end if;
                     if P = 1 then
                        Info.Supports_PIN_V1 := True;
                     elsif P = 2 then
                        Info.Supports_PIN_V2 := True;
                     end if;
                  end loop;
               end;

            when 16#07# =>  --  maxCredentialCountInList
               declare
                  Val : U64;
               begin
                  CBOR.Decode_Uint (Resp, Pos, Resp_Len, Val, Step);
                  if not Step or else Val > U64 (U32'Last) then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  Info.Max_Cred_Count_In_List := U32 (Val);
               end;

            when 16#08# =>  --  maxCredentialIdLength
               declare
                  Val : U64;
               begin
                  CBOR.Decode_Uint (Resp, Pos, Resp_Len, Val, Step);
                  if not Step or else Val > U64 (U32'Last) then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  Info.Max_Cred_ID_Length := U32 (Val);
               end;

            when 16#0A# =>  --  algorithms (CTAP 2.1 array of { "alg": int, "type": text })
               declare
                  Cnt     : Index;
                  M_Pairs : Index;
                  KO, KL  : Index;
                  Alg_Val : Integer;
               begin
                  CBOR.Decode_Array_Header (Resp, Pos, Resp_Len, Cnt, Step);
                  if not Step then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  for A in Index range 1 .. Cnt loop
                     pragma Loop_Invariant (Pos <= Resp_Len);
                     CBOR.Decode_Map_Header (Resp, Pos, Resp_Len, M_Pairs, Step);
                     if not Step then
                        Info := Default_Authenticator_Info;
                        Result := Invalid_CBOR;
                        return;
                     end if;
                     for M in Index range 1 .. M_Pairs loop
                        pragma Loop_Invariant (Pos <= Resp_Len);
                        CBOR.Decode_Text (Resp, Pos, Resp_Len, KO, KL, Step);
                        if not Step then
                           Info := Default_Authenticator_Info;
                           Result := Invalid_CBOR;
                           return;
                        end if;
                        if KL = 3 and then Matches_ASCII_At (Resp, KO, "alg") then
                           CBOR.Decode_Int (Resp, Pos, Resp_Len, Alg_Val, Step);
                           if not Step then
                              Info := Default_Authenticator_Info;
                              Result := Invalid_CBOR;
                              return;
                           end if;
                           case Algorithm_From_Code (Alg_Val) is
                              when COSE_ES256     => Info.Supports_ES256 := True;
                              when COSE_EdDSA     => Info.Supports_Ed25519 := True;
                              when COSE_ES384     => Info.Supports_ES384 := True;
                              when COSE_ML_DSA_44 => Info.Supports_ML_DSA_44 := True;
                              when COSE_ML_DSA_65 => Info.Supports_ML_DSA_65 := True;
                              when COSE_ML_DSA_87 => Info.Supports_ML_DSA_87 := True;
                              when others         => null;
                           end case;
                        else
                           CBOR.Skip_Item (Resp, Pos, Resp_Len, Step);
                           if not Step then
                              Info := Default_Authenticator_Info;
                              Result := Invalid_CBOR;
                              return;
                           end if;
                        end if;
                     end loop;
                  end loop;
                  Info.Has_Algorithms := (Cnt > 0);
               end;

            when 16#0D# =>  --  minPINLength
               declare
                  Val : U64;
               begin
                  CBOR.Decode_Uint (Resp, Pos, Resp_Len, Val, Step);
                  if not Step or else Val > U64 (U32'Last) then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  Info.Min_PIN_Length := U32 (Val);
               end;

            when 16#0E# =>  --  firmwareVersion
               declare
                  Val : U64;
               begin
                  CBOR.Decode_Uint (Resp, Pos, Resp_Len, Val, Step);
                  if not Step or else Val > U64 (U32'Last) then
                     Info := Default_Authenticator_Info;
                     Result := Invalid_CBOR;
                     return;
                  end if;
                  Info.Firmware_Version := U32 (Val);
                  Info.Has_Firmware_Version := True;
               end;

            when others =>
               CBOR.Skip_Item (Resp, Pos, Resp_Len, Step);
               if not Step then
                  Info := Default_Authenticator_Info;
                  Result := Invalid_CBOR;
                  return;
               end if;
         end case;
      end loop;

      if not Has_Ver or else not Info.Has_AAGUID then
         Info := Default_Authenticator_Info;
         Result := Malformed_Response;
         return;
      end if;

      Info.Valid := True;
      Result := Success;
   end Get_Info;

   ---------------------------------------------------------------------------
   --  ClientPIN (0x06)
   ---------------------------------------------------------------------------

   procedure Wipe_PIN_Token (Token : in out PIN_Token) is
   begin
      Scrub (Token.Data);
      Token.Len := 0;
      Token.Permissions := 0;
      Token.Valid := False;
   end Wipe_PIN_Token;

   procedure Compute_PIN_UV_Auth_Param
     (Ops       : in  Crypto_Ops;
      Token     : in  PIN_Token;
      Message   : in  Bytes;
      Param     : out Bytes_32;
      Param_Len : out Index;
      OK        : out Boolean)
   is
   begin
      Proto_Authenticate
        (Ops       => Ops,
         Proto     => Token.Protocol,
         Key       => Token.Data (0 .. Token.Len - 1),
         Message   => Message,
         Param     => Param,
         Param_Len => Param_Len,
         OK        => OK);
   end Compute_PIN_UV_Auth_Param;

   procedure Get_PIN_Retries
     (Ch                 : in  CTAPHID.Channel;
      Proto              : in  PIN_Protocol;
      Retries            : out U32;
      Power_Cycle_Needed : out Boolean;
      Result             : out Status)
   is
      Req      : Bytes (0 .. 15) := (others => 0);
      Pos      : Index := 1;
      Resp     : Bytes (0 .. Max_CTAP_Msg - 1);
      Resp_Len : Index;
      Pairs    : Index;
      Key      : U64;
      Val      : U64;
      Has_Ret  : Boolean := False;
      Step     : Boolean;
   begin
      Retries := 0;
      Power_Cycle_Needed := False;

      Req (0) := CMD_Client_PIN;
      CBOR.Encode_Map_Header (Req, Pos, 2, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, PIN_Protocol_Num (Proto), Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 2, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, Sub_Get_PIN_Retries, Step);
      pragma Assert (Step);

      CTAP2_Transact (Ch, Req (0 .. Pos - 1), Resp, Resp_Len, Result);
      if Result /= Success then
         return;
      end if;

      Pos := 1;
      CBOR.Decode_Map_Header (Resp, Pos, Resp_Len, Pairs, Step);
      if not Step then
         Result := Invalid_CBOR;
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Pos <= Resp_Len);
         CBOR.Decode_Uint (Resp, Pos, Resp_Len, Key, Step);
         if not Step then
            Retries := 0;
            Power_Cycle_Needed := False;
            Result := Invalid_CBOR;
            return;
         end if;

         if Key = 3 then
            CBOR.Decode_Uint (Resp, Pos, Resp_Len, Val, Step);
            if not Step or else Val > U64 (U32'Last) then
               Retries := 0;
               Power_Cycle_Needed := False;
               Result := Invalid_CBOR;
               return;
            end if;
            Retries := U32 (Val);
            Has_Ret := True;
         elsif Key = 4 then
            CBOR.Decode_Bool (Resp, Pos, Resp_Len, Power_Cycle_Needed, Step);
            if not Step then
               Retries := 0;
               Power_Cycle_Needed := False;
               Result := Invalid_CBOR;
               return;
            end if;
         else
            CBOR.Skip_Item (Resp, Pos, Resp_Len, Step);
            if not Step then
               Retries := 0;
               Power_Cycle_Needed := False;
               Result := Invalid_CBOR;
               return;
            end if;
         end if;
      end loop;

      if not Has_Ret then
         Retries := 0;
         Power_Cycle_Needed := False;
         Result := Malformed_Response;
         return;
      end if;

      Result := Success;
   end Get_PIN_Retries;

   procedure Get_Key_Agreement
     (Ch       : in  CTAPHID.Channel;
      Proto    : in  PIN_Protocol;
      Peer_Key : out COSE_Key;
      Result   : out Status)
   is
      Req      : Bytes (0 .. 15) := (others => 0);
      Pos      : Index := 1;
      Resp     : Bytes (0 .. Max_CTAP_Msg - 1);
      Resp_Len : Index;
      Pairs    : Index;
      Key      : U64;
      Parsed   : COSE_Key := Empty_COSE_Key;
      Has_Key  : Boolean := False;
      Step     : Boolean;
   begin
      Peer_Key := Empty_COSE_Key;

      Req (0) := CMD_Client_PIN;
      CBOR.Encode_Map_Header (Req, Pos, 2, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, PIN_Protocol_Num (Proto), Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 2, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, Sub_Get_Key_Agreement, Step);
      pragma Assert (Step);

      CTAP2_Transact (Ch, Req (0 .. Pos - 1), Resp, Resp_Len, Result);
      if Result /= Success then
         return;
      end if;

      Pos := 1;
      CBOR.Decode_Map_Header (Resp, Pos, Resp_Len, Pairs, Step);
      if not Step then
         Result := Invalid_CBOR;
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Pos <= Resp_Len);
         pragma Loop_Invariant (if Has_Key then Valid_P256_Key (Parsed));
         CBOR.Decode_Uint (Resp, Pos, Resp_Len, Key, Step);
         if not Step then
            Result := Invalid_CBOR;
            return;
         end if;

         if Key = 1 then
            Auth_Data.Decode_COSE_Key (Resp, Pos, Resp_Len, Parsed, Step);
            if not Step or else not Valid_P256_Key (Parsed) then
               Result := Malformed_Response;
               return;
            end if;
            Has_Key := True;
         else
            CBOR.Skip_Item (Resp, Pos, Resp_Len, Step);
            if not Step then
               Result := Invalid_CBOR;
               return;
            end if;
         end if;
      end loop;

      if not Has_Key then
         Result := Malformed_Response;
         return;
      end if;

      Peer_Key := Parsed;
      Result := Success;
   end Get_Key_Agreement;

   procedure Do_Get_PIN_Token
     (Ch          : in  CTAPHID.Channel;
      Ops         : in  Crypto_Ops;
      Proto       : in  PIN_Protocol;
      PIN         : in  Bytes;
      Use_Perms   : in  Boolean;
      Permissions : in  Byte;
      RP_ID       : in  Bytes;
      Token       : out PIN_Token;
      Result      : out Status)
   is
      Peer_Key     : COSE_Key;
      Priv         : Bytes_32;
      Pub_X        : Bytes_32;
      Pub_Y        : Bytes_32;
      Shared_X     : Bytes_32;
      AES_Key      : Bytes_32;
      HMAC_Key     : Bytes_32;
      PIN_Digest   : Bytes_32;
      PIN_Hash_Enc : Bytes (0 .. 79);
      PIN_Enc_Len  : Index;
      Req          : Bytes (0 .. Max_CTAP_Req - 1) := (others => 0);
      Pos          : Index := 1;
      Resp         : Bytes (0 .. Max_CTAP_Msg - 1);
      Resp_Len     : Index;
      Dec_Plain    : Bytes (0 .. 63);
      Dec_Len      : Index;
      Enc_Tok_Off  : Index := 0;
      Enc_Tok_Len  : Index := 0;
      Has_Tok      : Boolean := False;
      Map_Entries  : U64;
      Step         : Boolean;

      procedure Scrub_All with
        Global => (Output => (Priv, Shared_X, AES_Key, HMAC_Key, PIN_Digest, Dec_Plain)),
        Post   => (for all B of Priv => B = 0)
                  and then (for all B of Shared_X => B = 0)
                  and then (for all B of AES_Key => B = 0)
                  and then (for all B of HMAC_Key => B = 0)
                  and then (for all B of PIN_Digest => B = 0)
                  and then (for all B of Dec_Plain => B = 0);

      procedure Scrub_All is
      begin
         pragma Warnings (GNATprove, Off, "unused assignment",
                          Reason => "scrub transient ClientPIN secrets; kept by Inspection_Point");
         Priv := (others => 0);
         Shared_X := (others => 0);
         AES_Key := (others => 0);
         HMAC_Key := (others => 0);
         PIN_Digest := (others => 0);
         Dec_Plain := (others => 0);
         pragma Warnings (GNATprove, On, "unused assignment");
         pragma Inspection_Point (Priv, Shared_X, AES_Key, HMAC_Key, PIN_Digest, Dec_Plain);
      end Scrub_All;
   begin
      Token := Empty_PIN_Token;

      --  Step 1: Obtain authenticator's ephemeral P-256 key agreement key.
      Get_Key_Agreement (Ch, Proto, Peer_Key, Result);
      if Result /= Success then
         goto Cleanup;
      end if;

      --  Step 2: Generate platform ephemeral P-256 keypair and run ECDH.
      Ops.P256_Keygen.all (Priv, Pub_X, Pub_Y, Step);
      if not Step then
         Result := Crypto_Failure;
         goto Cleanup;
      end if;

      Ops.P256_ECDH.all (Priv, Peer_Key.X (0 .. 31), Peer_Key.Y (0 .. 31), Shared_X, Step);
      if not Step then
         Result := Crypto_Failure;
         goto Cleanup;
      end if;

      Derive_Shared_Keys (Ops, Proto, Shared_X, AES_Key, HMAC_Key, Step);
      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "ClientPIN getPinToken uses AES_Key only; HMAC_Key is scrubbed");
      pragma Unreferenced (HMAC_Key);
      pragma Warnings (GNATprove, On, "unused assignment");
      if not Step then
         Result := Crypto_Failure;
         goto Cleanup;
      end if;

      --  Step 3: Compute left(SHA-256(PIN), 16) and encrypt under shared secret.
      Ops.SHA256.all (PIN, PIN_Digest, Step);
      if not Step then
         Result := Crypto_Failure;
         goto Cleanup;
      end if;

      Proto_Encrypt
        (Ops, Proto, AES_Key, PIN_Digest (0 .. 15), PIN_Hash_Enc, PIN_Enc_Len, Step);
      if not Step then
         Result := Crypto_Failure;
         goto Cleanup;
      end if;

      --  Step 4: Encode canonical CTAP2 ClientPIN request map.
      --  Keys in ascending order: 1 (proto), 2 (subcmd), 3 (keyAgreement),
      --  6 (pinHashEnc), [9 (permissions)], [10 (rpId)].
      if Use_Perms then
         Map_Entries := (if RP_ID'Length > 0 then 6 else 5);
      else
         Map_Entries := 4;
      end if;

      Req (0) := CMD_Client_PIN;
      CBOR.Encode_Map_Header (Req, Pos, Map_Entries, Step);
      if not Step then
         Result := Buffer_Too_Small;
         goto Cleanup;
      end if;

      CBOR.Encode_Uint (Req, Pos, 1, Step);
      if not Step then
         Result := Buffer_Too_Small;
         goto Cleanup;
      end if;
      CBOR.Encode_Uint (Req, Pos, PIN_Protocol_Num (Proto), Step);
      if not Step then
         Result := Buffer_Too_Small;
         goto Cleanup;
      end if;

      CBOR.Encode_Uint (Req, Pos, 2, Step);
      if not Step then
         Result := Buffer_Too_Small;
         goto Cleanup;
      end if;
      CBOR.Encode_Uint
        (Req, Pos, (if Use_Perms then Sub_Get_PIN_Token_Perms else Sub_Get_PIN_Token), Step);
      if not Step then
         Result := Buffer_Too_Small;
         goto Cleanup;
      end if;

      CBOR.Encode_Uint (Req, Pos, 3, Step);
      if not Step then
         Result := Buffer_Too_Small;
         goto Cleanup;
      end if;
      Auth_Data.Encode_COSE_P256_Key (Req, Pos, -25, Pub_X, Pub_Y, Step);
      if not Step then
         Result := Buffer_Too_Small;
         goto Cleanup;
      end if;

      CBOR.Encode_Uint (Req, Pos, 6, Step);
      if not Step then
         Result := Buffer_Too_Small;
         goto Cleanup;
      end if;
      CBOR.Encode_Bytes (Req, Pos, PIN_Hash_Enc (0 .. PIN_Enc_Len - 1), Step);
      if not Step then
         Result := Buffer_Too_Small;
         goto Cleanup;
      end if;

      if Use_Perms then
         CBOR.Encode_Uint (Req, Pos, 9, Step);
         if not Step then
            Result := Buffer_Too_Small;
            goto Cleanup;
         end if;
         CBOR.Encode_Uint (Req, Pos, U64 (Permissions), Step);
         if not Step then
            Result := Buffer_Too_Small;
            goto Cleanup;
         end if;

         if RP_ID'Length > 0 then
            CBOR.Encode_Uint (Req, Pos, 10, Step);
            if not Step then
               Result := Buffer_Too_Small;
               goto Cleanup;
            end if;
            CBOR.Encode_Text (Req, Pos, RP_ID, Step);
            if not Step then
               Result := Buffer_Too_Small;
               goto Cleanup;
            end if;
         end if;
      end if;

      --  Step 5: Exchange with authenticator and parse { 2: pinUvAuthTokenEnc }.
      CTAP2_Transact (Ch, Req (0 .. Pos - 1), Resp, Resp_Len, Result);
      if Result /= Success then
         goto Cleanup;
      end if;

      declare
         R_Pos : Index := 1;
         Pairs : Index;
         Key   : U64;
         V_Off : Index;
         V_Len : Index;
      begin
         CBOR.Decode_Map_Header (Resp, R_Pos, Resp_Len, Pairs, Step);
         if not Step then
            Result := Invalid_CBOR;
            goto Cleanup;
         end if;

         for I in Index range 1 .. Pairs loop
            pragma Loop_Invariant (R_Pos <= Resp_Len);
            pragma Loop_Invariant
              (if Has_Tok then
                 Enc_Tok_Len in 1 .. 80
                 and then Enc_Tok_Off <= Resp_Len
                 and then Enc_Tok_Len <= Resp_Len - Enc_Tok_Off);

            CBOR.Decode_Uint (Resp, R_Pos, Resp_Len, Key, Step);
            if not Step then
               Result := Invalid_CBOR;
               goto Cleanup;
            end if;

            if Key = 2 then
               CBOR.Decode_Bytes (Resp, R_Pos, Resp_Len, V_Off, V_Len, Step);
               if not Step or else V_Len < 1 or else V_Len > 80 then
                  Result := Malformed_Response;
                  goto Cleanup;
               end if;
               Enc_Tok_Off := V_Off;
               Enc_Tok_Len := V_Len;
               Has_Tok := True;
            else
               CBOR.Skip_Item (Resp, R_Pos, Resp_Len, Step);
               if not Step then
                  Result := Invalid_CBOR;
                  goto Cleanup;
               end if;
            end if;
         end loop;
      end;

      if not Has_Tok then
         Result := Malformed_Response;
         goto Cleanup;
      end if;

      --  Step 6: Decrypt pinUvAuthToken (must be 16 or 32 bytes).
      declare
         Cipher_Slice : Bytes (0 .. 79) := (others => 0);
      begin
         Cipher_Slice (0 .. Enc_Tok_Len - 1) :=
           Resp (Enc_Tok_Off .. Enc_Tok_Off + Enc_Tok_Len - 1);
         Proto_Decrypt
           (Ops, Proto, AES_Key, Cipher_Slice (0 .. Enc_Tok_Len - 1),
            Dec_Plain, Dec_Len, Step);
      end;

      if not Step or else (Dec_Len /= 16 and then Dec_Len /= 32) then
         Result := Malformed_Response;
         goto Cleanup;
      end if;

      Token.Data := (others => 0);
      Token.Data (0 .. Dec_Len - 1) := Dec_Plain (0 .. Dec_Len - 1);
      Token.Len := Dec_Len;
      Token.Protocol := Proto;
      Token.Permissions := (if Use_Perms then Permissions else 0);
      Token.Valid := True;
      Result := Success;

      <<Cleanup>>
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "scrubbing sensitive ClientPIN locals on all exits");
      pragma Warnings (GNATprove, Off, "is set by * but not used after the call",
                       Reason => "scrubbing sensitive ClientPIN locals on all exits");
      Scrub_All;
      pragma Warnings (GNATprove, On, "is set by * but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      if Result /= Success then
         Wipe_PIN_Token (Token);
      end if;
   end Do_Get_PIN_Token;

   procedure Get_PIN_Token
     (Ch     : in  CTAPHID.Channel;
      Ops    : in  Crypto_Ops;
      Proto  : in  PIN_Protocol;
      PIN    : in  Bytes;
      Token  : out PIN_Token;
      Result : out Status)
   is
      Empty_RP : constant Bytes (0 .. -1) := (others => 0);
   begin
      Do_Get_PIN_Token (Ch, Ops, Proto, PIN, False, 0, Empty_RP, Token, Result);
   end Get_PIN_Token;

   procedure Get_PIN_Token_With_Permissions
     (Ch          : in  CTAPHID.Channel;
      Ops         : in  Crypto_Ops;
      Proto       : in  PIN_Protocol;
      PIN         : in  Bytes;
      Permissions : in  Byte;
      RP_ID       : in  Bytes;
      Token       : out PIN_Token;
      Result      : out Status)
   is
   begin
      Do_Get_PIN_Token (Ch, Ops, Proto, PIN, True, Permissions, RP_ID, Token, Result);
   end Get_PIN_Token_With_Permissions;

   ---------------------------------------------------------------------------
   --  CredentialManagement (0x0A / 0x41)
   ---------------------------------------------------------------------------

   procedure Get_Creds_Metadata
     (Ch          : in  CTAPHID.Channel;
      Ops         : in  Crypto_Ops;
      Token       : in  PIN_Token;
      Use_Preview : in  Boolean;
      Meta        : out Creds_Metadata;
      Result      : out Status)
   is
      Auth_Msg   : constant Bytes (0 .. 0) := (0 => Sub_CM_Get_Metadata);
      Auth_Param : Bytes_32;
      Auth_Len   : Index;
      Req        : Bytes (0 .. 95) := (others => 0);
      Pos        : Index := 1;
      Resp       : Bytes (0 .. Max_CTAP_Msg - 1);
      Resp_Len   : Index;
      Pairs      : Index;
      Key        : U64;
      Val        : U64;
      Has_Exist  : Boolean := False;
      Has_Rem    : Boolean := False;
      Step       : Boolean;
   begin
      Meta := (Existing_Count => 0, Remaining_Count => 0, Valid => False);

      Compute_PIN_UV_Auth_Param (Ops, Token, Auth_Msg, Auth_Param, Auth_Len, Step);
      if not Step then
         Result := Crypto_Failure;
         return;
      end if;

      Req (0) := (if Use_Preview then CMD_Cred_Mgmt_Preview else CMD_Cred_Mgmt);
      CBOR.Encode_Map_Header (Req, Pos, 3, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, U64 (Sub_CM_Get_Metadata), Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 3, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, PIN_Protocol_Num (Token.Protocol), Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 4, Step);
      pragma Assert (Step);
      CBOR.Encode_Bytes (Req, Pos, Auth_Param (0 .. Auth_Len - 1), Step);
      pragma Assert (Step);

      CTAP2_Transact (Ch, Req (0 .. Pos - 1), Resp, Resp_Len, Result);
      if Result /= Success then
         return;
      end if;

      Pos := 1;
      CBOR.Decode_Map_Header (Resp, Pos, Resp_Len, Pairs, Step);
      if not Step then
         Result := Invalid_CBOR;
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Pos <= Resp_Len);
         CBOR.Decode_Uint (Resp, Pos, Resp_Len, Key, Step);
         if not Step then
            Result := Invalid_CBOR;
            return;
         end if;

         if Key = 1 then
            CBOR.Decode_Uint (Resp, Pos, Resp_Len, Val, Step);
            if not Step or else Val > U64 (U32'Last) then
               Result := Invalid_CBOR;
               return;
            end if;
            Meta.Existing_Count := U32 (Val);
            Has_Exist := True;
         elsif Key = 2 then
            CBOR.Decode_Uint (Resp, Pos, Resp_Len, Val, Step);
            if not Step or else Val > U64 (U32'Last) then
               Result := Invalid_CBOR;
               return;
            end if;
            Meta.Remaining_Count := U32 (Val);
            Has_Rem := True;
         else
            CBOR.Skip_Item (Resp, Pos, Resp_Len, Step);
            if not Step then
               Result := Invalid_CBOR;
               return;
            end if;
         end if;
      end loop;

      if not (Has_Exist and then Has_Rem) then
         Meta := (Existing_Count => 0, Remaining_Count => 0, Valid => False);
         Result := Malformed_Response;
         return;
      end if;

      Meta.Valid := True;
      Result := Success;
   end Get_Creds_Metadata;

   procedure Parse_RP_Response
     (Buf    : in  Bytes;
      Limit  : in  Index;
      RP     : out RP_Entry;
      Result : out Status)
   is
      Pos      : Index := 1;
      Pairs    : Index;
      Key      : U64;
      Val      : U64;
      Off      : Index;
      Len      : Index;
      Has_RP   : Boolean := False;
      Has_Hash : Boolean := False;
      Step     : Boolean;
   begin
      RP :=
        (RP_ID       => (others => 0),
         RP_ID_Len   => 0,
         RP_Name     => (others => 0),
         RP_Name_Len => 0,
         RP_ID_Hash  => (others => 0),
         Total_RPs   => 0,
         Valid       => False);

      CBOR.Decode_Map_Header (Buf, Pos, Limit, Pairs, Step);
      if not Step then
         Result := Invalid_CBOR;
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Pos <= Limit);
         pragma Loop_Invariant
           (if Has_RP then RP.RP_ID_Len in 1 .. Max_RP_ID_Len else RP.RP_ID_Len = 0);

         CBOR.Decode_Uint (Buf, Pos, Limit, Key, Step);
         if not Step then
            RP.RP_ID_Len := 0;
            Result := Invalid_CBOR;
            return;
         end if;

         case Key is
            when 3 =>  --  rp
               Parse_RP_Map
                 (Buf, Pos, Limit, RP.RP_ID, RP.RP_ID_Len, RP.RP_Name, RP.RP_Name_Len, Step);
               if not Step then
                  RP.RP_ID_Len := 0;
                  Result := Invalid_CBOR;
                  return;
               end if;
               Has_RP := True;

            when 4 =>  --  rpIDHash (32 bytes)
               CBOR.Decode_Bytes (Buf, Pos, Limit, Off, Len, Step);
               if not Step or else Len /= 32 then
                  RP.RP_ID_Len := 0;
                  Result := Malformed_Response;
                  return;
               end if;
               RP.RP_ID_Hash := Buf (Off .. Off + 31);
               Has_Hash := True;

            when 5 =>  --  totalRPs (Begin only)
               CBOR.Decode_Uint (Buf, Pos, Limit, Val, Step);
               if not Step or else Val > U64 (U32'Last) then
                  RP.RP_ID_Len := 0;
                  Result := Invalid_CBOR;
                  return;
               end if;
               RP.Total_RPs := U32 (Val);

            when others =>
               CBOR.Skip_Item (Buf, Pos, Limit, Step);
               if not Step then
                  RP.RP_ID_Len := 0;
                  Result := Invalid_CBOR;
                  return;
               end if;
         end case;
      end loop;

      if not (Has_RP and then Has_Hash) then
         RP.RP_ID_Len := 0;
         Result := Malformed_Response;
         return;
      end if;

      RP.Valid := True;
      Result := Success;
   end Parse_RP_Response;

   procedure Enumerate_RPs_Begin
     (Ch          : in  CTAPHID.Channel;
      Ops         : in  Crypto_Ops;
      Token       : in  PIN_Token;
      Use_Preview : in  Boolean;
      RP          : out RP_Entry;
      Result      : out Status)
   is
      Auth_Msg   : constant Bytes (0 .. 0) := (0 => Sub_CM_Enum_RPs_Begin);
      Auth_Param : Bytes_32;
      Auth_Len   : Index;
      Req        : Bytes (0 .. 95) := (others => 0);
      Pos        : Index := 1;
      Resp       : Bytes (0 .. Max_CTAP_Msg - 1);
      Resp_Len   : Index;
      Step       : Boolean;
   begin
      RP :=
        (RP_ID       => (others => 0),
         RP_ID_Len   => 0,
         RP_Name     => (others => 0),
         RP_Name_Len => 0,
         RP_ID_Hash  => (others => 0),
         Total_RPs   => 0,
         Valid       => False);

      Compute_PIN_UV_Auth_Param (Ops, Token, Auth_Msg, Auth_Param, Auth_Len, Step);
      if not Step then
         Result := Crypto_Failure;
         return;
      end if;

      Req (0) := (if Use_Preview then CMD_Cred_Mgmt_Preview else CMD_Cred_Mgmt);
      CBOR.Encode_Map_Header (Req, Pos, 3, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, U64 (Sub_CM_Enum_RPs_Begin), Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 3, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, PIN_Protocol_Num (Token.Protocol), Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 4, Step);
      pragma Assert (Step);
      CBOR.Encode_Bytes (Req, Pos, Auth_Param (0 .. Auth_Len - 1), Step);
      pragma Assert (Step);

      CTAP2_Transact (Ch, Req (0 .. Pos - 1), Resp, Resp_Len, Result);
      if Result /= Success then
         return;
      end if;

      Parse_RP_Response (Resp, Resp_Len, RP, Result);
   end Enumerate_RPs_Begin;

   procedure Enumerate_RPs_Next
     (Ch          : in  CTAPHID.Channel;
      Use_Preview : in  Boolean;
      RP          : out RP_Entry;
      Result      : out Status)
   is
      Req      : Bytes (0 .. 15) := (others => 0);
      Pos      : Index := 1;
      Resp     : Bytes (0 .. Max_CTAP_Msg - 1);
      Resp_Len : Index;
      Step     : Boolean;
   begin
      RP :=
        (RP_ID       => (others => 0),
         RP_ID_Len   => 0,
         RP_Name     => (others => 0),
         RP_Name_Len => 0,
         RP_ID_Hash  => (others => 0),
         Total_RPs   => 0,
         Valid       => False);

      Req (0) := (if Use_Preview then CMD_Cred_Mgmt_Preview else CMD_Cred_Mgmt);
      CBOR.Encode_Map_Header (Req, Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, U64 (Sub_CM_Enum_RPs_Next), Step);
      pragma Assert (Step);

      CTAP2_Transact (Ch, Req (0 .. Pos - 1), Resp, Resp_Len, Result);
      if Result /= Success then
         return;
      end if;

      Parse_RP_Response (Resp, Resp_Len, RP, Result);
   end Enumerate_RPs_Next;

   procedure Parse_Cred_Response
     (Buf    : in  Bytes;
      Limit  : in  Index;
      Cred   : out Credential_Entry;
      Result : out Status)
   is
      Pos      : Index := 1;
      Pairs    : Index;
      Key      : U64;
      Val      : U64;
      Has_ID   : Boolean := False;
      Has_Key  : Boolean := False;
      Step     : Boolean;
   begin
      Cred :=
        (User              => Empty_User_Entity,
         Cred_ID           => (others => 0),
         Cred_ID_Len       => 0,
         Public_Key        => Empty_COSE_Key,
         Total_Credentials => 0,
         Cred_Protect      => 0,
         Valid             => False);

      CBOR.Decode_Map_Header (Buf, Pos, Limit, Pairs, Step);
      if not Step then
         Result := Invalid_CBOR;
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Pos <= Limit);
         pragma Loop_Invariant
           (if Has_ID then Cred.Cred_ID_Len in 1 .. Auth_Data.Max_Cred_ID_Len
            else Cred.Cred_ID_Len = 0);
         pragma Loop_Invariant (if Has_Key then Valid_COSE_Key (Cred.Public_Key));

         CBOR.Decode_Uint (Buf, Pos, Limit, Key, Step);
         if not Step then
            Cred.Cred_ID_Len := 0;
            Result := Invalid_CBOR;
            return;
         end if;

         case Key is
            when 6 =>  --  user
               Parse_User_Map (Buf, Pos, Limit, Cred.User, Step);
               if not Step then
                  Cred.Cred_ID_Len := 0;
                  Result := Invalid_CBOR;
                  return;
               end if;

            when 7 =>  --  credentialID descriptor
               Parse_Cred_Descriptor (Buf, Pos, Limit, Cred.Cred_ID, Cred.Cred_ID_Len, Step);
               if not Step then
                  Cred.Cred_ID_Len := 0;
                  Result := Invalid_CBOR;
                  return;
               end if;
               Has_ID := True;

            when 8 =>  --  publicKey COSE_Key
               Auth_Data.Decode_COSE_Key (Buf, Pos, Limit, Cred.Public_Key, Step);
               if not Step then
                  Cred.Cred_ID_Len := 0;
                  Result := Malformed_Response;
                  return;
               end if;
               Has_Key := True;

            when 9 =>  --  totalCredentials (Begin only)
               CBOR.Decode_Uint (Buf, Pos, Limit, Val, Step);
               if not Step or else Val > U64 (U32'Last) then
                  Cred.Cred_ID_Len := 0;
                  Result := Invalid_CBOR;
                  return;
               end if;
               Cred.Total_Credentials := U32 (Val);

            when 10 =>  --  credProtect
               CBOR.Decode_Uint (Buf, Pos, Limit, Val, Step);
               if not Step or else Val > U64 (U32'Last) then
                  Cred.Cred_ID_Len := 0;
                  Result := Invalid_CBOR;
                  return;
               end if;
               Cred.Cred_Protect := U32 (Val);

            when others =>
               CBOR.Skip_Item (Buf, Pos, Limit, Step);
               if not Step then
                  Cred.Cred_ID_Len := 0;
                  Result := Invalid_CBOR;
                  return;
               end if;
         end case;
      end loop;

      if not (Has_ID and then Has_Key) then
         Cred.Cred_ID_Len := 0;
         Result := Malformed_Response;
         return;
      end if;

      Cred.Valid := True;
      Result := Success;
   end Parse_Cred_Response;

   procedure Enumerate_Credentials_Begin
     (Ch          : in  CTAPHID.Channel;
      Ops         : in  Crypto_Ops;
      Token       : in  PIN_Token;
      Use_Preview : in  Boolean;
      RP_ID_Hash  : in  Bytes_32;
      Cred        : out Credential_Entry;
      Result      : out Status)
   is
      --  subCommandParams = { 1: rpIDHash } (1 + 1 + 2 + 32 = 36 bytes)
      --  auth input = [0x04] || subCommandParams (37 bytes)
      Auth_Msg   : Bytes (0 .. 63) := (others => 0);
      A_Pos      : Index := 1;
      Auth_Param : Bytes_32;
      Auth_Len   : Index;
      Req        : Bytes (0 .. 127) := (others => 0);
      Pos        : Index := 1;
      Resp       : Bytes (0 .. Max_CTAP_Msg - 1);
      Resp_Len   : Index;
      Step       : Boolean;
   begin
      Cred :=
        (User              => Empty_User_Entity,
         Cred_ID           => (others => 0),
         Cred_ID_Len       => 0,
         Public_Key        => Empty_COSE_Key,
         Total_Credentials => 0,
         Cred_Protect      => 0,
         Valid             => False);

      Auth_Msg (0) := Sub_CM_Enum_Creds_Begin;
      CBOR.Encode_Map_Header (Auth_Msg, A_Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Auth_Msg, A_Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Bytes (Auth_Msg, A_Pos, RP_ID_Hash, Step);
      pragma Assert (Step and then A_Pos = 37);

      Compute_PIN_UV_Auth_Param
        (Ops, Token, Auth_Msg (0 .. A_Pos - 1), Auth_Param, Auth_Len, Step);
      if not Step then
         Result := Crypto_Failure;
         return;
      end if;

      Req (0) := (if Use_Preview then CMD_Cred_Mgmt_Preview else CMD_Cred_Mgmt);
      CBOR.Encode_Map_Header (Req, Pos, 4, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, U64 (Sub_CM_Enum_Creds_Begin), Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 2, Step);
      pragma Assert (Step);
      --  Embed the exact canonical subCommandParams CBOR map { 1: rpIDHash }.
      Req (Pos .. Pos + (A_Pos - 1) - 1) := Auth_Msg (1 .. A_Pos - 1);
      Pos := Pos + (A_Pos - 1);
      CBOR.Encode_Uint (Req, Pos, 3, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, PIN_Protocol_Num (Token.Protocol), Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 4, Step);
      pragma Assert (Step);
      CBOR.Encode_Bytes (Req, Pos, Auth_Param (0 .. Auth_Len - 1), Step);
      pragma Assert (Step);

      CTAP2_Transact (Ch, Req (0 .. Pos - 1), Resp, Resp_Len, Result);
      if Result /= Success then
         return;
      end if;

      Parse_Cred_Response (Resp, Resp_Len, Cred, Result);
   end Enumerate_Credentials_Begin;

   procedure Enumerate_Credentials_Next
     (Ch          : in  CTAPHID.Channel;
      Use_Preview : in  Boolean;
      Cred        : out Credential_Entry;
      Result      : out Status)
   is
      Req      : Bytes (0 .. 15) := (others => 0);
      Pos      : Index := 1;
      Resp     : Bytes (0 .. Max_CTAP_Msg - 1);
      Resp_Len : Index;
      Step     : Boolean;
   begin
      Cred :=
        (User              => Empty_User_Entity,
         Cred_ID           => (others => 0),
         Cred_ID_Len       => 0,
         Public_Key        => Empty_COSE_Key,
         Total_Credentials => 0,
         Cred_Protect      => 0,
         Valid             => False);

      Req (0) := (if Use_Preview then CMD_Cred_Mgmt_Preview else CMD_Cred_Mgmt);
      CBOR.Encode_Map_Header (Req, Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, 1, Step);
      pragma Assert (Step);
      CBOR.Encode_Uint (Req, Pos, U64 (Sub_CM_Enum_Creds_Next), Step);
      pragma Assert (Step);

      CTAP2_Transact (Ch, Req (0 .. Pos - 1), Resp, Resp_Len, Result);
      if Result /= Success then
         return;
      end if;

      Parse_Cred_Response (Resp, Resp_Len, Cred, Result);
   end Enumerate_Credentials_Next;

   ---------------------------------------------------------------------------
   --  Extension Parsing Helpers for authData
   ---------------------------------------------------------------------------

   procedure Parse_Extension_HMAC_Bool
     (Auth_Bytes : in  Bytes;
      Ext_Off    : in  Index;
      Ext_Len    : in  Index;
      Found      : out Boolean;
      Enabled    : out Boolean)
   is
      Limit : constant Index := Ext_Off + Ext_Len;
      Pos   : Index := Ext_Off;
      Pairs : Index;
      K_Off : Index;
      K_Len : Index;
      Val   : Boolean;
      Step  : Boolean;
   begin
      Found := False;
      Enabled := False;

      CBOR.Decode_Map_Header (Auth_Bytes, Pos, Limit, Pairs, Step);
      if not Step then
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Pos <= Limit);
         CBOR.Decode_Text (Auth_Bytes, Pos, Limit, K_Off, K_Len, Step);
         if not Step then
            return;
         end if;

         if K_Len = 11 and then Matches_ASCII_At (Auth_Bytes, K_Off, "hmac-secret") then
            CBOR.Decode_Bool (Auth_Bytes, Pos, Limit, Val, Step);
            if Step and then Pos <= Limit then
               Found := True;
               Enabled := Val;
            end if;
            return;
         else
            CBOR.Skip_Item (Auth_Bytes, Pos, Limit, Step);
            if not Step then
               return;
            end if;
         end if;
      end loop;
   end Parse_Extension_HMAC_Bool;

   procedure Parse_Extension_HMAC_Bytes
     (Auth_Bytes : in  Bytes;
      Ext_Off    : in  Index;
      Ext_Len    : in  Index;
      Out_Buf    : out Bytes;
      Out_Len    : out Index;
      Found      : out Boolean)
   is
      Limit : constant Index := Ext_Off + Ext_Len;
      Pos   : Index := Ext_Off;
      Pairs : Index;
      K_Off : Index;
      K_Len : Index;
      V_Off : Index;
      V_Len : Index;
      Step  : Boolean;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      Found := False;

      CBOR.Decode_Map_Header (Auth_Bytes, Pos, Limit, Pairs, Step);
      if not Step then
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Pos <= Limit);
         CBOR.Decode_Text (Auth_Bytes, Pos, Limit, K_Off, K_Len, Step);
         if not Step then
            return;
         end if;

         if K_Len = 11 and then Matches_ASCII_At (Auth_Bytes, K_Off, "hmac-secret") then
            CBOR.Decode_Bytes (Auth_Bytes, Pos, Limit, V_Off, V_Len, Step);
            if Step and then Pos <= Limit and then V_Len in 1 .. 80 then
               Out_Buf (0 .. V_Len - 1) := Auth_Bytes (V_Off .. V_Off + V_Len - 1);
               Out_Len := V_Len;
               Found := True;
            end if;
            return;
         else
            CBOR.Skip_Item (Auth_Bytes, Pos, Limit, Step);
            if not Step then
               return;
            end if;
         end if;
      end loop;
   end Parse_Extension_HMAC_Bytes;

   ---------------------------------------------------------------------------
   --  MakeCredential (0x01)
   ---------------------------------------------------------------------------

   procedure Make_Credential
     (Ch     : in  CTAPHID.Channel;
      Ops    : in  Crypto_Ops;
      Params : in  Make_Credential_Params;
      Token  : in  PIN_Token;
      Resp   : out Make_Credential_Response;
      Result : out Status)
   is
      Req        : Bytes (0 .. Max_CTAP_Req - 1) := (others => 0);
      Pos        : Index := 1;
      Raw_Resp   : Bytes (0 .. Max_CTAP_Msg - 1);
      Raw_Len    : Index;
      Auth_Param : Bytes_32 := (others => 0);
      Auth_Len   : Index := 0;
      Include_UV : constant Boolean := Params.User_Verification and then not Token.Valid;
      Has_Opts   : constant Boolean := Params.Resident_Key or else Include_UV;
      Map_Count  : U64 := 4;
      RP_Pairs   : U64;
      Usr_Pairs  : U64;
      Opt_Pairs  : U64;
      Step       : Boolean;
   begin
      Resp :=
        (Format              => (others => 0),
         Format_Len          => 0,
         Auth                => Auth_Data.Empty_Auth_Data,
         HMAC_Secret_Enabled => False,
         Valid               => False);

      if Token.Valid then
         Compute_PIN_UV_Auth_Param
           (Ops, Token, Params.Client_Data_Hash, Auth_Param, Auth_Len, Step);
         if not Step then
            Result := Crypto_Failure;
            return;
         end if;
         Map_Count := Map_Count + 2;
      end if;

      if Params.Enable_HMAC_Secret then
         Map_Count := Map_Count + 1;
      end if;
      if Has_Opts then
         Map_Count := Map_Count + 1;
      end if;

      Req (0) := CMD_Make_Credential;
      CBOR.Encode_Map_Header (Req, Pos, Map_Count, Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;

      --  1: clientDataHash (32 bytes)
      CBOR.Encode_Uint (Req, Pos, 1, Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      CBOR.Encode_Bytes (Req, Pos, Params.Client_Data_Hash, Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;

      --  2: rp { "id": text [, "name": text] }
      CBOR.Encode_Uint (Req, Pos, 2, Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      RP_Pairs := (if Params.RP_Name_Len > 0 then 2 else 1);
      CBOR.Encode_Map_Header (Req, Pos, RP_Pairs, Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      CBOR.Encode_Text_ASCII (Req, Pos, "id", Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      CBOR.Encode_Text (Req, Pos, Params.RP_ID (0 .. Params.RP_ID_Len - 1), Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      if Params.RP_Name_Len > 0 then
         CBOR.Encode_Text_ASCII (Req, Pos, "name", Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Text (Req, Pos, Params.RP_Name (0 .. Params.RP_Name_Len - 1), Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
      end if;

      --  3: user { "id": bstr [, "name": text] [, "displayName": text] }
      CBOR.Encode_Uint (Req, Pos, 3, Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      Usr_Pairs := 1
        + (if Params.User_Name_Len > 0 then U64 (1) else U64 (0))
        + (if Params.User_Display_Len > 0 then U64 (1) else U64 (0));
      CBOR.Encode_Map_Header (Req, Pos, Usr_Pairs, Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      CBOR.Encode_Text_ASCII (Req, Pos, "id", Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      CBOR.Encode_Bytes (Req, Pos, Params.User_ID (0 .. Params.User_ID_Len - 1), Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      if Params.User_Name_Len > 0 then
         CBOR.Encode_Text_ASCII (Req, Pos, "name", Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Text (Req, Pos, Params.User_Name (0 .. Params.User_Name_Len - 1), Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
      end if;
      if Params.User_Display_Len > 0 then
         CBOR.Encode_Text_ASCII (Req, Pos, "displayName", Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Text
           (Req, Pos, Params.User_Display_Name (0 .. Params.User_Display_Len - 1), Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
      end if;

      --  4: pubKeyCredParams [ { "alg": int, "type": "public-key" }, ... ]
      CBOR.Encode_Uint (Req, Pos, 4, Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      CBOR.Encode_Array_Header (Req, Pos, U64 (Params.Algorithms.Count), Step);
      if not Step then
         Result := Buffer_Too_Small;
         return;
      end if;
      for I in 1 .. Params.Algorithms.Count loop
         pragma Loop_Invariant (Pos <= Max_CTAP_Req);
         CBOR.Encode_Map_Header (Req, Pos, 2, Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Text_ASCII (Req, Pos, "alg", Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Int (Req, Pos, COSE_Alg_Code (Params.Algorithms.Items (I)), Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Text_ASCII (Req, Pos, "type", Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Text_ASCII (Req, Pos, "public-key", Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
      end loop;

      --  6: extensions { "hmac-secret": true }
      if Params.Enable_HMAC_Secret then
         CBOR.Encode_Uint (Req, Pos, 6, Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Map_Header (Req, Pos, 1, Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Text_ASCII (Req, Pos, "hmac-secret", Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Bool (Req, Pos, True, Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
      end if;

      --  7: options { ["rk": true] [, "uv": true] }
      if Has_Opts then
         CBOR.Encode_Uint (Req, Pos, 7, Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         Opt_Pairs :=
           (if Params.Resident_Key then U64 (1) else U64 (0)) +
           (if Include_UV then U64 (1) else U64 (0));
         CBOR.Encode_Map_Header (Req, Pos, Opt_Pairs, Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         if Params.Resident_Key then
            CBOR.Encode_Text_ASCII (Req, Pos, "rk", Step);
            if not Step then
               Result := Buffer_Too_Small;
               return;
            end if;
            CBOR.Encode_Bool (Req, Pos, True, Step);
            if not Step then
               Result := Buffer_Too_Small;
               return;
            end if;
         end if;
         if Include_UV then
            CBOR.Encode_Text_ASCII (Req, Pos, "uv", Step);
            if not Step then
               Result := Buffer_Too_Small;
               return;
            end if;
            CBOR.Encode_Bool (Req, Pos, True, Step);
            if not Step then
               Result := Buffer_Too_Small;
               return;
            end if;
         end if;
      end if;

      --  8 & 9: pinUvAuthParam + pinUvAuthProtocol
      if Token.Valid then
         CBOR.Encode_Uint (Req, Pos, 8, Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Bytes (Req, Pos, Auth_Param (0 .. Auth_Len - 1), Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Uint (Req, Pos, 9, Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
         CBOR.Encode_Uint (Req, Pos, PIN_Protocol_Num (Token.Protocol), Step);
         if not Step then
            Result := Buffer_Too_Small;
            return;
         end if;
      end if;

      CTAP2_Transact (Ch, Req (0 .. Pos - 1), Raw_Resp, Raw_Len, Result);
      if Result /= Success then
         return;
      end if;

      Parse_Make_Credential_Response (Raw_Resp, Raw_Len, Resp, Result);
   end Make_Credential;

   procedure Parse_Make_Credential_Response
     (Raw_Resp : in  Bytes;
      Raw_Len  : in  Index;
      Resp     : out Make_Credential_Response;
      Result   : out Status)
   is
      R_Pos    : Index := 1;
      Pairs    : Index;
      Key      : U64;
      Off      : Index;
      Len      : Index;
      Has_Auth : Boolean := False;
      Found_HS : Boolean;
      En_HS    : Boolean;
      Step     : Boolean;
   begin
      Resp :=
        (Format              => (others => 0),
         Format_Len          => 0,
         Auth                => Auth_Data.Empty_Auth_Data,
         HMAC_Secret_Enabled => False,
         Valid               => False);

      CBOR.Decode_Map_Header (Raw_Resp, R_Pos, Raw_Len, Pairs, Step);
      if not Step then
         Result := Invalid_CBOR;
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (R_Pos <= Raw_Len);
         pragma Loop_Invariant (not Resp.Valid);
         pragma Loop_Invariant
           (if Has_Auth then
              Resp.Auth.Valid
              and then Resp.Auth.Has_Attested
              and then Valid_COSE_Key (Resp.Auth.Public_Key));

         CBOR.Decode_Uint (Raw_Resp, R_Pos, Raw_Len, Key, Step);
         if not Step then
            Result := Invalid_CBOR;
            return;
         end if;

         case Key is
            when 1 =>  --  fmt
               CBOR.Decode_Text (Raw_Resp, R_Pos, Raw_Len, Off, Len, Step);
               if not Step then
                  Result := Invalid_CBOR;
                  return;
               end if;
               if Len <= 32 then
                  Resp.Format_Len := Len;
                  if Len > 0 then
                     Resp.Format (0 .. Len - 1) := Raw_Resp (Off .. Off + Len - 1);
                  end if;
               end if;

            when 2 =>  --  authData (parsed in-place to keep stack usage minimal)
               CBOR.Decode_Bytes (Raw_Resp, R_Pos, Raw_Len, Off, Len, Step);
               if not Step or else Len < Auth_Data.Min_Auth_Data_Len then
                  Result := Malformed_Response;
                  return;
               end if;
               Auth_Data.Parse_At (Raw_Resp, Off, Len, Resp.Auth, Step);
               if not Step or else not Resp.Auth.Has_Attested then
                  Result := Malformed_Response;
                  return;
               end if;
               if Resp.Auth.Has_Ext then
                  Parse_Extension_HMAC_Bool
                    (Raw_Resp, Off + Resp.Auth.Ext_Offset, Resp.Auth.Ext_Len,
                     Found_HS, En_HS);
                  if Found_HS then
                     Resp.HMAC_Secret_Enabled := En_HS;
                  end if;
               end if;
               Has_Auth := True;

            when others =>  --  attStmt (3) or optional extensions
               CBOR.Skip_Item (Raw_Resp, R_Pos, Raw_Len, Step);
               if not Step then
                  Result := Invalid_CBOR;
                  return;
               end if;
         end case;
      end loop;

      if not Has_Auth then
         Result := Malformed_Response;
         return;
      end if;

      Resp.Valid := True;
      Result := Success;
   end Parse_Make_Credential_Response;

   ---------------------------------------------------------------------------
   --  GetAssertion (0x02) & GetNextAssertion (0x08)
   ---------------------------------------------------------------------------

   procedure Wipe_Assertion_Secrets (Resp : in out Get_Assertion_Response) is
   begin
      Scrub (Resp.HMAC_Output1);
      Scrub (Resp.HMAC_Output2);
      Resp.Has_HMAC_Secret := False;
      Resp.Has_HMAC_Output2 := False;
   end Wipe_Assertion_Secrets;

   procedure Parse_Assertion_Response
     (Buf          : in  Bytes;
      Limit        : in  Index;
      Ops          : in  Crypto_Ops;
      Has_HMAC_Key : in  Boolean;
      HMAC_Proto   : in  PIN_Protocol;
      HMAC_AES_Key : in  Bytes_32;
      Resp         : out Get_Assertion_Response;
      Result       : out Status)
   is
      Pos      : Index := 1;
      Pairs    : Index;
      Key      : U64;
      Val      : U64;
      Off      : Index;
      Len      : Index;
      Has_Auth : Boolean := False;
      Has_Sig  : Boolean := False;
      Step     : Boolean;
   begin
      Resp :=
        (Has_Cred_ID      => False,
         Cred_ID          => (others => 0),
         Cred_ID_Len      => 0,
         Auth             => Auth_Data.Empty_Auth_Data,
         Signature        => (others => 0),
         Signature_Len    => 0,
         User             => Empty_User_Entity,
         Num_Credentials  => 1,
         Has_HMAC_Secret  => False,
         HMAC_Output1     => (others => 0),
         Has_HMAC_Output2 => False,
         HMAC_Output2     => (others => 0),
         Valid            => False);

      CBOR.Decode_Map_Header (Buf, Pos, Limit, Pairs, Step);
      if not Step then
         Result := Invalid_CBOR;
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Pos <= Limit);
         pragma Loop_Invariant (not Resp.Valid);
         pragma Loop_Invariant (if Has_Auth then Resp.Auth.Valid);
         pragma Loop_Invariant
           (if Has_Sig then Resp.Signature_Len in 1 .. Max_Sig_Len
            else Resp.Signature_Len = 0);

         CBOR.Decode_Uint (Buf, Pos, Limit, Key, Step);
         if not Step then
            Resp.Signature_Len := 0;
            Wipe_Assertion_Secrets (Resp);
            Result := Invalid_CBOR;
            return;
         end if;

         case Key is
            when 1 =>  --  credential descriptor
               Parse_Cred_Descriptor (Buf, Pos, Limit, Resp.Cred_ID, Resp.Cred_ID_Len, Step);
               if not Step then
                  Resp.Signature_Len := 0;
                  Wipe_Assertion_Secrets (Resp);
                  Result := Invalid_CBOR;
                  return;
               end if;
               Resp.Has_Cred_ID := True;

            when 2 =>  --  authData (parsed in-place to keep stack usage minimal)
               CBOR.Decode_Bytes (Buf, Pos, Limit, Off, Len, Step);
               if not Step or else Len < Auth_Data.Min_Auth_Data_Len then
                  Resp.Signature_Len := 0;
                  Wipe_Assertion_Secrets (Resp);
                  Result := Malformed_Response;
                  return;
               end if;
               declare
                  Enc_HMAC   : Bytes (0 .. 79);
                  Enc_Len    : Index;
                  Found_HMAC : Boolean;
                  Plain_HMAC : Bytes (0 .. 63);
                  Plain_Len  : Index;
               begin
                  Auth_Data.Parse_At (Buf, Off, Len, Resp.Auth, Step);
                  if not Step then
                     Resp.Signature_Len := 0;
                     Wipe_Assertion_Secrets (Resp);
                     Result := Malformed_Response;
                     return;
                  end if;

                  if Has_HMAC_Key and then Resp.Auth.Has_Ext then
                     Parse_Extension_HMAC_Bytes
                       (Buf, Off + Resp.Auth.Ext_Offset, Resp.Auth.Ext_Len,
                        Enc_HMAC, Enc_Len, Found_HMAC);
                     if Found_HMAC then
                        Proto_Decrypt
                          (Ops, HMAC_Proto, HMAC_AES_Key, Enc_HMAC (0 .. Enc_Len - 1),
                           Plain_HMAC, Plain_Len, Step);
                        if not Step or else (Plain_Len /= 32 and then Plain_Len /= 64) then
                           Resp.Signature_Len := 0;
                           Wipe_Assertion_Secrets (Resp);
                           Result := Malformed_Response;
                           return;
                        end if;
                        Resp.HMAC_Output1 := Plain_HMAC (0 .. 31);
                        Resp.Has_HMAC_Secret := True;
                        if Plain_Len = 64 then
                           Resp.HMAC_Output2 := Plain_HMAC (32 .. 63);
                           Resp.Has_HMAC_Output2 := True;
                        end if;
                        pragma Warnings (GNATprove, Off, "statement has no effect",
                                         Reason => "scrub transient hmac-secret plaintext");
                        pragma Warnings (GNATprove, Off, "is set by * but not used after the call",
                                         Reason => "scrub transient hmac-secret plaintext");
                        Scrub (Plain_HMAC);
                        pragma Warnings (GNATprove, On, "is set by * but not used after the call");
                        pragma Warnings (GNATprove, On, "statement has no effect");
                     end if;
                  end if;
               end;
               Has_Auth := True;

            when 3 =>  --  signature (Ed25519, DER ES256/ES384, or ML-DSA-44/65/87)
               CBOR.Decode_Bytes (Buf, Pos, Limit, Off, Len, Step);
               if not Step or else Len < 1 or else Len > Max_Sig_Len then
                  Resp.Signature_Len := 0;
                  Wipe_Assertion_Secrets (Resp);
                  Result := Malformed_Response;
                  return;
               end if;
               Resp.Signature (0 .. Len - 1) := Buf (Off .. Off + Len - 1);
               Resp.Signature_Len := Len;
               Has_Sig := True;

            when 4 =>  --  user
               Parse_User_Map (Buf, Pos, Limit, Resp.User, Step);
               if not Step then
                  Resp.Signature_Len := 0;
                  Wipe_Assertion_Secrets (Resp);
                  Result := Invalid_CBOR;
                  return;
               end if;

            when 5 =>  --  numberOfCredentials
               CBOR.Decode_Uint (Buf, Pos, Limit, Val, Step);
               if not Step or else Val > U64 (U32'Last) then
                  Resp.Signature_Len := 0;
                  Wipe_Assertion_Secrets (Resp);
                  Result := Invalid_CBOR;
                  return;
               end if;
               Resp.Num_Credentials := U32 (Val);

            when others =>
               CBOR.Skip_Item (Buf, Pos, Limit, Step);
               if not Step then
                  Resp.Signature_Len := 0;
                  Wipe_Assertion_Secrets (Resp);
                  Result := Invalid_CBOR;
                  return;
               end if;
         end case;
      end loop;

      if not (Has_Auth and then Has_Sig) then
         Resp.Signature_Len := 0;
         Wipe_Assertion_Secrets (Resp);
         Result := Malformed_Response;
         return;
      end if;

      Resp.Valid := True;
      Result := Success;
   end Parse_Assertion_Response;

   procedure Encode_Get_Assertion_Request
     (Params       : in  Get_Assertion_Params;
      Token        : in  PIN_Token;
      Auth_Param   : in  Bytes_32;
      Auth_Len     : in  Index;
      HS_Active    : in  Boolean;
      HS_Pub_X     : in  Bytes_32;
      HS_Pub_Y     : in  Bytes_32;
      Salt_Enc     : in  Bytes;
      Salt_Enc_Len : in  Index;
      Salt_Auth    : in  Bytes_32;
      Salt_Auth_Ln : in  Index;
      Req          : out Bytes;
      Req_Len      : out Index;
      OK           : out Boolean)
   is
      Pos        : Index := 1;
      Include_UP : constant Boolean := not Params.User_Presence;
      Include_UV : constant Boolean := Params.User_Verification and then not Token.Valid;
      Has_Opts   : constant Boolean := Include_UP or else Include_UV;
      Map_Count  : U64 := 2;
      Opt_Pairs  : U64;
      Step       : Boolean;
   begin
      Req := (others => 0);
      Req_Len := 0;
      OK := False;

      if Params.Has_Allow_Cred then
         Map_Count := Map_Count + 1;
      end if;
      if HS_Active then
         Map_Count := Map_Count + 1;
      end if;
      if Has_Opts then
         Map_Count := Map_Count + 1;
      end if;
      if Token.Valid then
         Map_Count := Map_Count + 2;
      end if;

      Req (0) := CMD_Get_Assertion;
      CBOR.Encode_Map_Header (Req, Pos, Map_Count, Step);
      if not Step then
         return;
      end if;

      --  1: rpId
      CBOR.Encode_Uint (Req, Pos, 1, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Text (Req, Pos, Params.RP_ID (0 .. Params.RP_ID_Len - 1), Step);
      if not Step then
         return;
      end if;

      --  2: clientDataHash
      CBOR.Encode_Uint (Req, Pos, 2, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Bytes (Req, Pos, Params.Client_Data_Hash, Step);
      if not Step then
         return;
      end if;

      --  3: allowList [ { "id": bstr, "type": "public-key" } ]
      if Params.Has_Allow_Cred then
         CBOR.Encode_Uint (Req, Pos, 3, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Array_Header (Req, Pos, 1, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Map_Header (Req, Pos, 2, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Text_ASCII (Req, Pos, "id", Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Bytes
           (Req, Pos, Params.Allow_Cred_ID (0 .. Params.Allow_Cred_ID_Len - 1), Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Text_ASCII (Req, Pos, "type", Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Text_ASCII (Req, Pos, "public-key", Step);
         if not Step then
            return;
         end if;
      end if;

      --  4: extensions { "hmac-secret": { 1: keyAgreement, 2: saltEnc, 3: saltAuth, 4: proto } }
      if HS_Active then
         CBOR.Encode_Uint (Req, Pos, 4, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Map_Header (Req, Pos, 1, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Text_ASCII (Req, Pos, "hmac-secret", Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Map_Header (Req, Pos, 4, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Uint (Req, Pos, 1, Step);
         if not Step then
            return;
         end if;
         Auth_Data.Encode_COSE_P256_Key (Req, Pos, -25, HS_Pub_X, HS_Pub_Y, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Uint (Req, Pos, 2, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Bytes (Req, Pos, Salt_Enc (0 .. Salt_Enc_Len - 1), Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Uint (Req, Pos, 3, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Bytes (Req, Pos, Salt_Auth (0 .. Salt_Auth_Ln - 1), Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Uint (Req, Pos, 4, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Uint (Req, Pos, PIN_Protocol_Num (Params.HMAC_Secret.Proto), Step);
         if not Step then
            return;
         end if;
      end if;

      --  5: options { ["up": false] [, "uv": true] }
      if Has_Opts then
         CBOR.Encode_Uint (Req, Pos, 5, Step);
         if not Step then
            return;
         end if;
         Opt_Pairs :=
           (if Include_UP then U64 (1) else U64 (0)) +
           (if Include_UV then U64 (1) else U64 (0));
         CBOR.Encode_Map_Header (Req, Pos, Opt_Pairs, Step);
         if not Step then
            return;
         end if;
         if Include_UP then
            CBOR.Encode_Text_ASCII (Req, Pos, "up", Step);
            if not Step then
               return;
            end if;
            CBOR.Encode_Bool (Req, Pos, False, Step);
            if not Step then
               return;
            end if;
         end if;
         if Include_UV then
            CBOR.Encode_Text_ASCII (Req, Pos, "uv", Step);
            if not Step then
               return;
            end if;
            CBOR.Encode_Bool (Req, Pos, True, Step);
            if not Step then
               return;
            end if;
         end if;
      end if;

      --  6 & 7: pinUvAuthParam + pinUvAuthProtocol
      if Token.Valid then
         CBOR.Encode_Uint (Req, Pos, 6, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Bytes (Req, Pos, Auth_Param (0 .. Auth_Len - 1), Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Uint (Req, Pos, 7, Step);
         if not Step then
            return;
         end if;
         CBOR.Encode_Uint (Req, Pos, PIN_Protocol_Num (Token.Protocol), Step);
         if not Step then
            return;
         end if;
      end if;

      Req_Len := Pos;
      OK := True;
   end Encode_Get_Assertion_Request;

   procedure Get_Assertion
     (Ch     : in  CTAPHID.Channel;
      Ops    : in  Crypto_Ops;
      Params : in  Get_Assertion_Params;
      Token  : in  PIN_Token;
      Resp   : out Get_Assertion_Response;
      Result : out Status)
   is
      Req          : Bytes (0 .. Max_CTAP_Req - 1);
      Req_Len      : Index;
      Raw_Resp     : Bytes (0 .. Max_CTAP_Msg - 1);
      Raw_Len      : Index;
      Auth_Param   : Bytes_32 := (others => 0);
      Auth_Len     : Index := 0;

      --  Ephemeral state for hmac-secret extension.
      Peer_Key     : COSE_Key;
      HS_Priv      : Bytes_32;
      HS_Pub_X     : Bytes_32 := (others => 0);
      HS_Pub_Y     : Bytes_32 := (others => 0);
      HS_Shared_X  : Bytes_32;
      HS_AES_Key   : Bytes_32 := (others => 0);
      HS_HMAC_Key  : Bytes_32;
      Salt_Enc     : Bytes (0 .. 79) := (others => 0);
      Salt_Enc_Len : Index := 0;
      Salt_Auth    : Bytes_32 := (others => 0);
      Salt_Auth_Ln : Index := 0;
      HS_Active    : Boolean := False;
      Step         : Boolean;

      procedure Scrub_HS with
        Global => (Output => (HS_Priv, HS_Shared_X, HS_AES_Key, HS_HMAC_Key)),
        Post   => (for all B of HS_Priv => B = 0)
                  and then (for all B of HS_Shared_X => B = 0)
                  and then (for all B of HS_AES_Key => B = 0)
                  and then (for all B of HS_HMAC_Key => B = 0);

      procedure Scrub_HS is
      begin
         pragma Warnings (GNATprove, Off, "unused assignment",
                          Reason => "scrub transient hmac-secret keys; kept by Inspection_Point");
         HS_Priv := (others => 0);
         HS_Shared_X := (others => 0);
         HS_AES_Key := (others => 0);
         HS_HMAC_Key := (others => 0);
         pragma Warnings (GNATprove, On, "unused assignment");
         pragma Inspection_Point (HS_Priv, HS_Shared_X, HS_AES_Key, HS_HMAC_Key);
      end Scrub_HS;
   begin
      Resp :=
        (Has_Cred_ID      => False,
         Cred_ID          => (others => 0),
         Cred_ID_Len      => 0,
         Auth             => Auth_Data.Empty_Auth_Data,
         Signature        => (others => 0),
         Signature_Len    => 0,
         User             => Empty_User_Entity,
         Num_Credentials  => 1,
         Has_HMAC_Secret  => False,
         HMAC_Output1     => (others => 0),
         Has_HMAC_Output2 => False,
         HMAC_Output2     => (others => 0),
         Valid            => False);

      --  Prepare optional hmac-secret shared secret & encrypted salts.
      if Params.HMAC_Secret.Enabled then
         Get_Key_Agreement (Ch, Params.HMAC_Secret.Proto, Peer_Key, Result);
         if Result /= Success then
            goto Cleanup;
         end if;

         Ops.P256_Keygen.all (HS_Priv, HS_Pub_X, HS_Pub_Y, Step);
         if not Step then
            Result := Crypto_Failure;
            goto Cleanup;
         end if;

         Ops.P256_ECDH.all (HS_Priv, Peer_Key.X (0 .. 31), Peer_Key.Y (0 .. 31), HS_Shared_X, Step);
         if not Step then
            Result := Crypto_Failure;
            goto Cleanup;
         end if;

         Derive_Shared_Keys
           (Ops, Params.HMAC_Secret.Proto, HS_Shared_X, HS_AES_Key, HS_HMAC_Key, Step);
         if not Step then
            Result := Crypto_Failure;
            goto Cleanup;
         end if;

         if Params.HMAC_Secret.Has_Salt2 then
            declare
               Salts : Bytes_64 := (others => 0);
            begin
               Salts (0 .. 31) := Params.HMAC_Secret.Salt1;
               Salts (32 .. 63) := Params.HMAC_Secret.Salt2;
               Proto_Encrypt
                 (Ops, Params.HMAC_Secret.Proto, HS_AES_Key, Salts,
                  Salt_Enc, Salt_Enc_Len, Step);
            end;
         else
            Proto_Encrypt
              (Ops, Params.HMAC_Secret.Proto, HS_AES_Key, Params.HMAC_Secret.Salt1,
               Salt_Enc, Salt_Enc_Len, Step);
         end if;
         if not Step then
            Result := Crypto_Failure;
            goto Cleanup;
         end if;

         Proto_Authenticate
           (Ops, Params.HMAC_Secret.Proto, HS_HMAC_Key,
            Salt_Enc (0 .. Salt_Enc_Len - 1), Salt_Auth, Salt_Auth_Ln, Step);
         if not Step then
            Result := Crypto_Failure;
            goto Cleanup;
         end if;

         HS_Active := True;
      end if;

      if Token.Valid then
         Compute_PIN_UV_Auth_Param
           (Ops, Token, Params.Client_Data_Hash, Auth_Param, Auth_Len, Step);
         if not Step then
            Result := Crypto_Failure;
            goto Cleanup;
         end if;
      end if;

      Encode_Get_Assertion_Request
        (Params       => Params,
         Token        => Token,
         Auth_Param   => Auth_Param,
         Auth_Len     => Auth_Len,
         HS_Active    => HS_Active,
         HS_Pub_X     => HS_Pub_X,
         HS_Pub_Y     => HS_Pub_Y,
         Salt_Enc     => Salt_Enc,
         Salt_Enc_Len => Salt_Enc_Len,
         Salt_Auth    => Salt_Auth,
         Salt_Auth_Ln => Salt_Auth_Ln,
         Req          => Req,
         Req_Len      => Req_Len,
         OK           => Step);
      if not Step then
         Result := Buffer_Too_Small;
         goto Cleanup;
      end if;

      CTAP2_Transact (Ch, Req (0 .. Req_Len - 1), Raw_Resp, Raw_Len, Result);
      if Result /= Success then
         goto Cleanup;
      end if;

      Parse_Assertion_Response
        (Buf          => Raw_Resp,
         Limit        => Raw_Len,
         Ops          => Ops,
         Has_HMAC_Key => HS_Active,
         HMAC_Proto   => Params.HMAC_Secret.Proto,
         HMAC_AES_Key => HS_AES_Key,
         Resp         => Resp,
         Result       => Result);

      <<Cleanup>>
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "scrubbing transient hmac-secret keys on all exits");
      pragma Warnings (GNATprove, Off, "is set by * but not used after the call",
                       Reason => "scrubbing transient hmac-secret keys on all exits");
      Scrub_HS;
      pragma Warnings (GNATprove, On, "is set by * but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Get_Assertion;

   procedure Get_Next_Assertion
     (Ch     : in  CTAPHID.Channel;
      Resp   : out Get_Assertion_Response;
      Result : out Status)
   is
      Req       : constant Bytes (0 .. 0) := (0 => CMD_Get_Next_Assertion);
      Raw_Resp  : Bytes (0 .. Max_CTAP_Msg - 1);
      Raw_Len   : Index;
      No_Ops    : constant Crypto_Ops := (others => <>);
      Zero_Key  : constant Bytes_32 := (others => 0);
   begin
      Resp :=
        (Has_Cred_ID      => False,
         Cred_ID          => (others => 0),
         Cred_ID_Len      => 0,
         Auth             => Auth_Data.Empty_Auth_Data,
         Signature        => (others => 0),
         Signature_Len    => 0,
         User             => Empty_User_Entity,
         Num_Credentials  => 1,
         Has_HMAC_Secret  => False,
         HMAC_Output1     => (others => 0),
         Has_HMAC_Output2 => False,
         HMAC_Output2     => (others => 0),
         Valid            => False);

      CTAP2_Transact (Ch, Req, Raw_Resp, Raw_Len, Result);
      if Result /= Success then
         return;
      end if;

      Parse_Assertion_Response
        (Buf          => Raw_Resp,
         Limit        => Raw_Len,
         Ops          => No_Ops,
         Has_HMAC_Key => False,
         HMAC_Proto   => PIN_Proto_V2,
         HMAC_AES_Key => Zero_Key,
         Resp         => Resp,
         Result       => Result);
   end Get_Next_Assertion;

end FIDO2.CTAP2;
