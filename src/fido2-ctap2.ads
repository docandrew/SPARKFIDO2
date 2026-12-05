--  FIDO2.CTAP2: Client to Authenticator Protocol v2.0 / v2.1 (CTAP2) in
--  100% SPARK.
--
--  Crypto-agnostic and transport-agnostic: callers supply an allocated
--  FIDO2.CTAPHID.Channel and a Crypto_Ops callback record implementing
--  FIPS 140-3 approved primitives (SHA-256, HMAC-SHA-256, HKDF-SHA-256,
--  AES-256-CBC, P-256 keygen & ECDH, CSPRNG).
--
--  Supported CTAP2 operations:
--    - GetInfo (0x04)
--    - ClientPIN (0x06): PIN/UV Auth Protocol v1 and v2 (getPinRetries,
--      getKeyAgreement, getPinToken, getPinUvAuthTokenUsingPinWithPermissions)
--    - CredentialManagement (0x0A & 0x41 preview): getCredsMetadata,
--      enumerateRPsBegin/Next, enumerateCredentialsBegin/Next
--    - MakeCredential (0x01): WebAuthn & SSH resident keys, Ed25519 (-8)
--      and ES256 (-7), rk/uv options, hmac-secret extension
--    - GetAssertion (0x02) & GetNextAssertion (0x08): WebAuthn & SSH
--      assertions, authData parsing, raw Ed25519 / DER ES256 signatures,
--      hmac-secret extension decryption
--
--  All transient PIN hashes, ephemeral P-256 private keys, ECDH shared
--  secrets, derived AES/HMAC keys, and failed/wiped PIN tokens are scrubbed
--  on every exit path with proved zeroization postconditions.

with FIDO2.Auth_Data;
with FIDO2.CTAPHID;

package FIDO2.CTAP2 with
  SPARK_Mode => On
is
   --  CTAP2 command bytes.
   CMD_Make_Credential    : constant Byte := 16#01#;
   CMD_Get_Assertion      : constant Byte := 16#02#;
   CMD_Get_Info           : constant Byte := 16#04#;
   CMD_Client_PIN         : constant Byte := 16#06#;
   CMD_Reset              : constant Byte := 16#07#;
   CMD_Get_Next_Assertion : constant Byte := 16#08#;
   CMD_Cred_Mgmt          : constant Byte := 16#0A#;
   CMD_Cred_Mgmt_Preview  : constant Byte := 16#41#;

   --  ClientPIN permission bitmasks (CTAP 2.1 §6.5.5.7).
   Perm_MC   : constant Byte := 16#01#;  --  MakeCredential
   Perm_GA   : constant Byte := 16#02#;  --  GetAssertion
   Perm_CM   : constant Byte := 16#04#;  --  CredentialManagement
   Perm_BE   : constant Byte := 16#08#;  --  BioEnrollment
   Perm_LBW  : constant Byte := 16#10#;  --  LargeBlobWrite
   Perm_ACFG : constant Byte := 16#20#;  --  AuthenticatorConfig

   --  Fixed stack-allocated upper bounds (zero heap allocation).
   --  Max_Sig_Len and Max_CTAP_Msg accommodate full FIPS 204 ML-DSA-87
   --  signatures (4,627 bytes) and attestation objects within CTAPHID's
   --  7,609-byte wire maximum.
   Max_RP_ID_Len    : constant := 256;
   Max_Name_Len     : constant := 128;
   Max_User_ID_Len  : constant := 64;
   Max_Sig_Len      : constant := Max_ML_DSA_Sig_Len;
   Max_Auth_Msg_Len : constant := 256;
   Max_CTAP_Req     : constant := 1024;
   Max_CTAP_Msg     : constant := CTAPHID.Max_Payload;

   ---------------------------------------------------------------------------
   --  FIPS 140-3 Cryptographic Primitive Callback Interface
   ---------------------------------------------------------------------------

   type SHA256_Fn is access procedure
     (Data   : in  Bytes;
      Digest : out Bytes_32;
      OK     : out Boolean);

   type HMAC_SHA256_Fn is access procedure
     (Key  : in  Bytes;
      Data : in  Bytes;
      Tag  : out Bytes_32;
      OK   : out Boolean);

   type HKDF_SHA256_Fn is access procedure
     (Salt    : in  Bytes;
      IKM     : in  Bytes;
      Info    : in  Bytes;
      Out_Key : out Bytes_32;
      OK      : out Boolean);

   --  AES-256-CBC without padding (Plaintext/Ciphertext length is 16, 32, or 64).
   type AES_256_CBC_Encrypt_Fn is access procedure
     (Key        : in  Bytes_32;
      IV         : in  Bytes_16;
      Plaintext  : in  Bytes;
      Ciphertext : out Bytes;
      OK         : out Boolean);

   type AES_256_CBC_Decrypt_Fn is access procedure
     (Key        : in  Bytes_32;
      IV         : in  Bytes_16;
      Ciphertext : in  Bytes;
      Plaintext  : out Bytes;
      OK         : out Boolean);

   type P256_Keygen_Fn is access procedure
     (Priv  : out Bytes_32;
      Pub_X : out Bytes_32;
      Pub_Y : out Bytes_32;
      OK    : out Boolean);

   --  Computes the 32-byte big-endian X coordinate of Priv * (Peer_X, Peer_Y).
   type P256_ECDH_Fn is access procedure
     (Priv     : in  Bytes_32;
      Peer_X   : in  Bytes_32;
      Peer_Y   : in  Bytes_32;
      Shared_X : out Bytes_32;
      OK       : out Boolean);

   type Random_Bytes_Fn is access procedure
     (Buf : out Bytes;
      OK  : out Boolean);

   type Crypto_Ops is record
      SHA256              : SHA256_Fn              := null;
      HMAC_SHA256         : HMAC_SHA256_Fn         := null;
      HKDF_SHA256         : HKDF_SHA256_Fn         := null;
      AES_256_CBC_Encrypt : AES_256_CBC_Encrypt_Fn := null;
      AES_256_CBC_Decrypt : AES_256_CBC_Decrypt_Fn := null;
      P256_Keygen         : P256_Keygen_Fn         := null;
      P256_ECDH           : P256_ECDH_Fn           := null;
      Random_Bytes        : Random_Bytes_Fn        := null;
   end record;

   function Crypto_Ready (Ops : Crypto_Ops) return Boolean
   is (Ops.SHA256 /= null
       and then Ops.HMAC_SHA256 /= null
       and then Ops.HKDF_SHA256 /= null
       and then Ops.AES_256_CBC_Encrypt /= null
       and then Ops.AES_256_CBC_Decrypt /= null
       and then Ops.P256_Keygen /= null
       and then Ops.P256_ECDH /= null
       and then Ops.Random_Bytes /= null);

   ---------------------------------------------------------------------------
   --  GetInfo (0x04) Types & Procedure
   ---------------------------------------------------------------------------

   type Option_State is (Opt_Not_Supported, Opt_False, Opt_True);

   type PIN_Protocol is (PIN_Proto_V1, PIN_Proto_V2);

   function PIN_Protocol_Num (P : PIN_Protocol) return U64
   is (case P is
          when PIN_Proto_V1 => 1,
          when PIN_Proto_V2 => 2);

   type Authenticator_Info is record
      Has_U2F_V2             : Boolean      := False;
      Has_FIDO_2_0           : Boolean      := False;
      Has_FIDO_2_1_Pre       : Boolean      := False;
      Has_FIDO_2_1           : Boolean      := False;
      Ext_HMAC_Secret        : Boolean      := False;
      Ext_Cred_Protect       : Boolean      := False;
      Ext_Cred_Blob          : Boolean      := False;
      Ext_Large_Blob_Key     : Boolean      := False;
      Ext_Min_PIN_Length     : Boolean      := False;
      AAGUID                 : Bytes_16     := (others => 0);
      Has_AAGUID             : Boolean      := False;
      Opt_Plat               : Option_State := Opt_Not_Supported;
      Opt_RK                 : Option_State := Opt_Not_Supported;
      Opt_Client_PIN         : Option_State := Opt_Not_Supported;
      Opt_UP                 : Option_State := Opt_True;
      Opt_UV                 : Option_State := Opt_Not_Supported;
      Opt_PIN_UV_Auth_Token  : Option_State := Opt_Not_Supported;
      Opt_Cred_Mgmt          : Option_State := Opt_Not_Supported;
      Opt_Cred_Mgmt_Preview  : Option_State := Opt_Not_Supported;
      Max_Msg_Size           : U32          := 1024;
      Supports_PIN_V1        : Boolean      := False;
      Supports_PIN_V2        : Boolean      := False;
      Max_Cred_Count_In_List : U32          := 0;
      Max_Cred_ID_Length     : U32          := 0;
      Min_PIN_Length         : U32          := 4;
      Firmware_Version       : U32          := 0;
      Has_Firmware_Version   : Boolean      := False;
      Has_Algorithms         : Boolean      := False;
      Supports_ES256         : Boolean      := False;
      Supports_Ed25519       : Boolean      := False;
      Supports_ES384         : Boolean      := False;
      Supports_ML_DSA_44     : Boolean      := False;
      Supports_ML_DSA_65     : Boolean      := False;
      Supports_ML_DSA_87     : Boolean      := False;
      Valid                  : Boolean      := False;
   end record;

   Default_Authenticator_Info : constant Authenticator_Info :=
     (Has_U2F_V2             => False,
      Has_FIDO_2_0           => False,
      Has_FIDO_2_1_Pre       => False,
      Has_FIDO_2_1           => False,
      Ext_HMAC_Secret        => False,
      Ext_Cred_Protect       => False,
      Ext_Cred_Blob          => False,
      Ext_Large_Blob_Key     => False,
      Ext_Min_PIN_Length     => False,
      AAGUID                 => (others => 0),
      Has_AAGUID             => False,
      Opt_Plat               => Opt_Not_Supported,
      Opt_RK                 => Opt_Not_Supported,
      Opt_Client_PIN         => Opt_Not_Supported,
      Opt_UP                 => Opt_True,
      Opt_UV                 => Opt_Not_Supported,
      Opt_PIN_UV_Auth_Token  => Opt_Not_Supported,
      Opt_Cred_Mgmt          => Opt_Not_Supported,
      Opt_Cred_Mgmt_Preview  => Opt_Not_Supported,
      Max_Msg_Size           => 1024,
      Supports_PIN_V1        => False,
      Supports_PIN_V2        => False,
      Max_Cred_Count_In_List => 0,
      Max_Cred_ID_Length     => 0,
      Min_PIN_Length         => 4,
      Firmware_Version       => 0,
      Has_Firmware_Version   => False,
      Has_Algorithms         => False,
      Supports_ES256         => False,
      Supports_Ed25519       => False,
      Supports_ES384         => False,
      Supports_ML_DSA_44     => False,
      Supports_ML_DSA_65     => False,
      Supports_ML_DSA_87     => False,
      Valid                  => False);

   function Supports_Cred_Mgmt (Info : Authenticator_Info) return Boolean
   is (Info.Opt_Cred_Mgmt = Opt_True or else Info.Opt_Cred_Mgmt_Preview = Opt_True);

   function Use_Cred_Mgmt_Preview (Info : Authenticator_Info) return Boolean
   is (Info.Opt_Cred_Mgmt /= Opt_True and then Info.Opt_Cred_Mgmt_Preview = Opt_True);

   function Preferred_PIN_Protocol (Info : Authenticator_Info) return PIN_Protocol
   is (if Info.Supports_PIN_V2 then PIN_Proto_V2 else PIN_Proto_V1);

   procedure Get_Info
     (Ch     : in  CTAPHID.Channel;
      Info   : out Authenticator_Info;
      Result : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch),
     Post => (if Result = Success then Info.Valid else not Info.Valid);

   ---------------------------------------------------------------------------
   --  ClientPIN (0x06) — PIN/UV Auth Protocol v1 and v2
   ---------------------------------------------------------------------------

   type PIN_Token is record
      Data        : Bytes_32     := (others => 0);
      Len         : Index        := 0;
      Protocol    : PIN_Protocol := PIN_Proto_V2;
      Permissions : Byte         := 0;
      Valid       : Boolean      := False;
   end record;

   Empty_PIN_Token : constant PIN_Token :=
     (Data        => (others => 0),
      Len         => 0,
      Protocol    => PIN_Proto_V2,
      Permissions => 0,
      Valid       => False);

   function Valid_PIN_Token (T : PIN_Token) return Boolean
   is (T.Valid and then (T.Len = 16 or else T.Len = 32));

   function Token_Zeroized (T : PIN_Token) return Boolean
   is (not T.Valid
       and then T.Len = 0
       and then T.Permissions = 0
       and then (for all B of T.Data => B = 0));

   --  Zeroize a PIN_Token in place (proved postcondition).
   procedure Wipe_PIN_Token (Token : in out PIN_Token)
   with
     Post => Token_Zeroized (Token);

   --  Compute pinUvAuthParam = Authenticate(Token, Message):
   --    Protocol v1 => 16-byte truncated HMAC-SHA-256
   --    Protocol v2 => 32-byte full HMAC-SHA-256
   procedure Compute_PIN_UV_Auth_Param
     (Ops       : in  Crypto_Ops;
      Token     : in  PIN_Token;
      Message   : in  Bytes;
      Param     : out Bytes_32;
      Param_Len : out Index;
      OK        : out Boolean)
   with
     Pre  => Crypto_Ready (Ops)
             and then Valid_PIN_Token (Token)
             and then Message'Length <= Max_Auth_Msg_Len,
     Post => (if OK then
                Param_Len = (if Token.Protocol = PIN_Proto_V1 then 16 else 32)
              else
                Param_Len = 0 and then (for all B of Param => B = 0));

   --  Subcommand 0x01: getPinRetries.
   procedure Get_PIN_Retries
     (Ch                 : in  CTAPHID.Channel;
      Proto              : in  PIN_Protocol;
      Retries            : out U32;
      Power_Cycle_Needed : out Boolean;
      Result             : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch),
     Post => (if Result /= Success then Retries = 0 and then not Power_Cycle_Needed);

   --  Subcommand 0x02: getKeyAgreement (returns validated P-256 COSE_Key).
   procedure Get_Key_Agreement
     (Ch       : in  CTAPHID.Channel;
      Proto    : in  PIN_Protocol;
      Peer_Key : out COSE_Key;
      Result   : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch),
     Post => (if Result = Success then Valid_P256_Key (Peer_Key) else not Peer_Key.Valid);

   --  Subcommand 0x05: legacy getPinToken (Protocol v1 or v2).
   procedure Get_PIN_Token
     (Ch     : in  CTAPHID.Channel;
      Ops    : in  Crypto_Ops;
      Proto  : in  PIN_Protocol;
      PIN    : in  Bytes;
      Token  : out PIN_Token;
      Result : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch)
             and then Crypto_Ready (Ops)
             and then PIN'Length in 4 .. 63,
     Post => (if Result = Success then
                Valid_PIN_Token (Token) and then Token.Protocol = Proto
              else
                Token_Zeroized (Token));

   --  Subcommand 0x09: CTAP 2.1 getPinUvAuthTokenUsingPinWithPermissions
   --  (Protocol v1 or v2, exact permissions bitmask and optional RP ID binding).
   procedure Get_PIN_Token_With_Permissions
     (Ch          : in  CTAPHID.Channel;
      Ops         : in  Crypto_Ops;
      Proto       : in  PIN_Protocol;
      PIN         : in  Bytes;
      Permissions : in  Byte;
      RP_ID       : in  Bytes;
      Token       : out PIN_Token;
      Result      : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch)
             and then Crypto_Ready (Ops)
             and then PIN'Length in 4 .. 63
             and then Permissions /= 0
             and then RP_ID'Length <= Max_RP_ID_Len,
     Post => (if Result = Success then
                Valid_PIN_Token (Token)
                and then Token.Protocol = Proto
                and then Token.Permissions = Permissions
              else
                Token_Zeroized (Token));

   ---------------------------------------------------------------------------
   --  CredentialManagement (0x0A / 0x41)
   ---------------------------------------------------------------------------

   type Creds_Metadata is record
      Existing_Count  : U32     := 0;
      Remaining_Count : U32     := 0;
      Valid           : Boolean := False;
   end record;

   type RP_Entry is record
      RP_ID       : Bytes (0 .. Max_RP_ID_Len - 1) := (others => 0);
      RP_ID_Len   : Index                          := 0;
      RP_Name     : Bytes (0 .. Max_Name_Len - 1)  := (others => 0);
      RP_Name_Len : Index                          := 0;
      RP_ID_Hash  : Bytes_32                       := (others => 0);
      Total_RPs   : U32                            := 0;
      Valid       : Boolean                        := False;
   end record;

   type User_Entity is record
      ID               : Bytes (0 .. Max_User_ID_Len - 1) := (others => 0);
      ID_Len           : Index                            := 0;
      Name             : Bytes (0 .. Max_Name_Len - 1)    := (others => 0);
      Name_Len         : Index                            := 0;
      Display_Name     : Bytes (0 .. Max_Name_Len - 1)    := (others => 0);
      Display_Name_Len : Index                            := 0;
      Present          : Boolean                          := False;
   end record;

   Empty_User_Entity : constant User_Entity :=
     (ID               => (others => 0),
      ID_Len           => 0,
      Name             => (others => 0),
      Name_Len         => 0,
      Display_Name     => (others => 0),
      Display_Name_Len => 0,
      Present          => False);

   type Credential_Entry is record
      User              : User_Entity           := Empty_User_Entity;
      Cred_ID           : Auth_Data.Cred_ID_Buf := (others => 0);
      Cred_ID_Len       : Index                 := 0;
      Public_Key        : COSE_Key              := Empty_COSE_Key;
      Total_Credentials : U32                   := 0;
      Cred_Protect      : U32                   := 0;
      Valid             : Boolean               := False;
   end record;

   procedure Get_Creds_Metadata
     (Ch          : in  CTAPHID.Channel;
      Ops         : in  Crypto_Ops;
      Token       : in  PIN_Token;
      Use_Preview : in  Boolean;
      Meta        : out Creds_Metadata;
      Result      : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch)
             and then Crypto_Ready (Ops)
             and then Valid_PIN_Token (Token),
     Post => (if Result = Success then Meta.Valid else not Meta.Valid);

   procedure Enumerate_RPs_Begin
     (Ch          : in  CTAPHID.Channel;
      Ops         : in  Crypto_Ops;
      Token       : in  PIN_Token;
      Use_Preview : in  Boolean;
      RP          : out RP_Entry;
      Result      : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch)
             and then Crypto_Ready (Ops)
             and then Valid_PIN_Token (Token),
     Post => (if Result = Success then
                RP.Valid and then RP.RP_ID_Len in 1 .. Max_RP_ID_Len
              else
                not RP.Valid and then RP.RP_ID_Len = 0);

   procedure Enumerate_RPs_Next
     (Ch          : in  CTAPHID.Channel;
      Use_Preview : in  Boolean;
      RP          : out RP_Entry;
      Result      : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch),
     Post => (if Result = Success then
                RP.Valid and then RP.RP_ID_Len in 1 .. Max_RP_ID_Len
              else
                not RP.Valid and then RP.RP_ID_Len = 0);

   procedure Enumerate_Credentials_Begin
     (Ch          : in  CTAPHID.Channel;
      Ops         : in  Crypto_Ops;
      Token       : in  PIN_Token;
      Use_Preview : in  Boolean;
      RP_ID_Hash  : in  Bytes_32;
      Cred        : out Credential_Entry;
      Result      : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch)
             and then Crypto_Ready (Ops)
             and then Valid_PIN_Token (Token),
     Post => (if Result = Success then
                Cred.Valid
                and then Cred.Cred_ID_Len in 1 .. Auth_Data.Max_Cred_ID_Len
                and then Valid_COSE_Key (Cred.Public_Key)
              else
                not Cred.Valid and then Cred.Cred_ID_Len = 0);

   procedure Enumerate_Credentials_Next
     (Ch          : in  CTAPHID.Channel;
      Use_Preview : in  Boolean;
      Cred        : out Credential_Entry;
      Result      : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch),
     Post => (if Result = Success then
                Cred.Valid
                and then Cred.Cred_ID_Len in 1 .. Auth_Data.Max_Cred_ID_Len
                and then Valid_COSE_Key (Cred.Public_Key)
              else
                not Cred.Valid and then Cred.Cred_ID_Len = 0);

   ---------------------------------------------------------------------------
   --  MakeCredential (0x01) — Crypto-Agile Ordered Algorithm Negotiation
   ---------------------------------------------------------------------------

   Max_Algorithm_Prefs : constant := 8;
   subtype Alg_Pref_Count is Natural range 0 .. Max_Algorithm_Prefs;
   subtype Alg_Pref_Index is Positive range 1 .. Max_Algorithm_Prefs;
   type Algorithm_Array is array (Alg_Pref_Index) of COSE_Algorithm;

   type Algorithm_List is record
      Items : Algorithm_Array := (others => COSE_Unknown);
      Count : Alg_Pref_Count  := 0;
   end record;

   function Is_Signing_Algorithm (Alg : COSE_Algorithm) return Boolean
   is (Alg in COSE_ES256 | COSE_EdDSA | COSE_ES384 |
              COSE_ML_DSA_44 | COSE_ML_DSA_65 | COSE_ML_DSA_87);

   function Valid_Algorithm_List (L : Algorithm_List) return Boolean
   is (L.Count in 1 .. Max_Algorithm_Prefs
       and then (for all I in 1 .. L.Count => Is_Signing_Algorithm (L.Items (I))));

   --  Default PQC-first crypto-agile preference list: negotiates FIPS 204
   --  ML-DSA-65 / ML-DSA-87 whenever the authenticator supports it and
   --  seamlessly falls back to Ed25519 -> ES384 (P-384) -> ES256 (P-256).
   Default_Agile_Algorithms : constant Algorithm_List :=
     (Items =>
        (1      => COSE_ML_DSA_65,
         2      => COSE_ML_DSA_87,
         3      => COSE_EdDSA,
         4      => COSE_ES384,
         5      => COSE_ES256,
         others => COSE_Unknown),
      Count => 5);

   function Single_Algorithm (Alg : COSE_Algorithm) return Algorithm_List
   is ((Items => (1 => Alg, others => COSE_Unknown), Count => 1))
   with
     Pre  => Is_Signing_Algorithm (Alg),
     Post => Valid_Algorithm_List (Single_Algorithm'Result);

   type Make_Credential_Params is record
      Client_Data_Hash   : Bytes_32                       := (others => 0);
      RP_ID              : Bytes (0 .. Max_RP_ID_Len - 1) := (others => 0);
      RP_ID_Len          : Index                          := 0;
      RP_Name            : Bytes (0 .. Max_Name_Len - 1)  := (others => 0);
      RP_Name_Len        : Index                          := 0;
      User_ID            : Bytes (0 .. Max_User_ID_Len - 1) := (others => 0);
      User_ID_Len        : Index                          := 0;
      User_Name          : Bytes (0 .. Max_Name_Len - 1)  := (others => 0);
      User_Name_Len      : Index                          := 0;
      User_Display_Name  : Bytes (0 .. Max_Name_Len - 1)  := (others => 0);
      User_Display_Len   : Index                          := 0;
      Algorithms         : Algorithm_List                 := Default_Agile_Algorithms;
      Resident_Key       : Boolean                        := True;
      User_Verification  : Boolean                        := False;
      Enable_HMAC_Secret : Boolean                        := False;
   end record;

   type Make_Credential_Response is record
      Format              : Bytes (0 .. 31)          := (others => 0);
      Format_Len          : Index                    := 0;
      Auth                : Auth_Data.Auth_Data_Info := Auth_Data.Empty_Auth_Data;
      HMAC_Secret_Enabled : Boolean                  := False;
      Valid               : Boolean                  := False;
   end record;

   procedure Make_Credential
     (Ch     : in  CTAPHID.Channel;
      Ops    : in  Crypto_Ops;
      Params : in  Make_Credential_Params;
      Token  : in  PIN_Token;
      Resp   : out Make_Credential_Response;
      Result : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch)
             and then (if Token.Valid then Crypto_Ready (Ops) and then Valid_PIN_Token (Token))
             and then Params.RP_ID_Len in 1 .. Max_RP_ID_Len
             and then Params.RP_Name_Len <= Max_Name_Len
             and then Params.User_ID_Len in 1 .. Max_User_ID_Len
             and then Params.User_Name_Len <= Max_Name_Len
             and then Params.User_Display_Len <= Max_Name_Len
             and then Valid_Algorithm_List (Params.Algorithms),
     Post => (if Result = Success then
                Resp.Valid
                and then Resp.Auth.Valid
                and then Resp.Auth.Has_Attested
                and then Valid_COSE_Key (Resp.Auth.Public_Key)
              else
                not Resp.Valid);

   ---------------------------------------------------------------------------
   --  GetAssertion (0x02) & GetNextAssertion (0x08)
   ---------------------------------------------------------------------------

   type HMAC_Secret_Input is record
      Enabled   : Boolean      := False;
      Proto     : PIN_Protocol := PIN_Proto_V2;
      Salt1     : Bytes_32     := (others => 0);
      Has_Salt2 : Boolean      := False;
      Salt2     : Bytes_32     := (others => 0);
   end record;

   No_HMAC_Secret : constant HMAC_Secret_Input :=
     (Enabled   => False,
      Proto     => PIN_Proto_V2,
      Salt1     => (others => 0),
      Has_Salt2 => False,
      Salt2     => (others => 0));

   type Get_Assertion_Params is record
      RP_ID             : Bytes (0 .. Max_RP_ID_Len - 1) := (others => 0);
      RP_ID_Len         : Index                          := 0;
      Client_Data_Hash  : Bytes_32                       := (others => 0);
      Has_Allow_Cred    : Boolean                        := False;
      Allow_Cred_ID     : Auth_Data.Cred_ID_Buf          := (others => 0);
      Allow_Cred_ID_Len : Index                          := 0;
      User_Presence     : Boolean                        := True;
      User_Verification : Boolean                        := False;
      HMAC_Secret       : HMAC_Secret_Input              := No_HMAC_Secret;
   end record;

   type Get_Assertion_Response is record
      Has_Cred_ID      : Boolean                  := False;
      Cred_ID          : Auth_Data.Cred_ID_Buf    := (others => 0);
      Cred_ID_Len      : Index                    := 0;
      Auth             : Auth_Data.Auth_Data_Info := Auth_Data.Empty_Auth_Data;
      Signature        : Bytes (0 .. Max_Sig_Len - 1) := (others => 0);
      Signature_Len    : Index                    := 0;
      User             : User_Entity              := Empty_User_Entity;
      Num_Credentials  : U32                      := 1;
      Has_HMAC_Secret  : Boolean                  := False;
      HMAC_Output1     : Bytes_32                 := (others => 0);
      Has_HMAC_Output2 : Boolean                  := False;
      HMAC_Output2     : Bytes_32                 := (others => 0);
      Valid            : Boolean                  := False;
   end record;

   --  Zeroize decrypted hmac-secret outputs in a Get_Assertion_Response.
   procedure Wipe_Assertion_Secrets (Resp : in out Get_Assertion_Response)
   with
     Post => not Resp.Has_HMAC_Secret
             and then not Resp.Has_HMAC_Output2
             and then Resp.Valid = Resp'Old.Valid
             and then Resp.Signature_Len = Resp'Old.Signature_Len
             and then (for all B of Resp.HMAC_Output1 => B = 0)
             and then (for all B of Resp.HMAC_Output2 => B = 0);

   procedure Get_Assertion
     (Ch     : in  CTAPHID.Channel;
      Ops    : in  Crypto_Ops;
      Params : in  Get_Assertion_Params;
      Token  : in  PIN_Token;
      Resp   : out Get_Assertion_Response;
      Result : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch)
             and then (if Token.Valid or else Params.HMAC_Secret.Enabled then Crypto_Ready (Ops))
             and then (if Token.Valid then Valid_PIN_Token (Token))
             and then Params.RP_ID_Len in 1 .. Max_RP_ID_Len
             and then (if Params.Has_Allow_Cred then
                         Params.Allow_Cred_ID_Len in 1 .. Auth_Data.Max_Cred_ID_Len),
     Post => (if Result = Success then
                Resp.Valid
                and then Resp.Auth.Valid
                and then Resp.Signature_Len in 1 .. Max_Sig_Len
              else
                not Resp.Valid
                and then Resp.Signature_Len = 0
                and then (for all B of Resp.HMAC_Output1 => B = 0)
                and then (for all B of Resp.HMAC_Output2 => B = 0));

   procedure Get_Next_Assertion
     (Ch     : in  CTAPHID.Channel;
      Resp   : out Get_Assertion_Response;
      Result : out Status)
   with
     Pre  => CTAPHID.Channel_Ready (Ch),
     Post => (if Result = Success then
                Resp.Valid
                and then Resp.Auth.Valid
                and then Resp.Signature_Len in 1 .. Max_Sig_Len
              else
                not Resp.Valid and then Resp.Signature_Len = 0);

end FIDO2.CTAP2;
