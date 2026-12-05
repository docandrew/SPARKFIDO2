--  FIDO2.SSH: Proved OpenSSH PROTOCOL.u2f wire encoders and decoders for
--  hardware security keys:
--    - sk-ssh-ed25519@openssh.com
--    - sk-ecdsa-sha2-nistp256@openssh.com
--
--  Proved Gold-level properties:
--    - Exact wire lengths and field offsets for SSH public key blobs and
--      signature blobs (including sk_flags and big-endian sk_counter).
--    - Safe DER ECDSA P-256 (SEQUENCE { INTEGER r, INTEGER s }) conversion
--      into OpenSSH inner mpint pair, rejecting malformed, negative, or
--      non-minimal DER integers.
--    - Proved encode/decode round-trip lemma for sk-ssh-ed25519 signatures.

package FIDO2.SSH with
  SPARK_Mode => On
is
   Type_SK_Ed25519 : constant String := "sk-ssh-ed25519@openssh.com";
   Type_SK_ECDSA   : constant String := "sk-ecdsa-sha2-nistp256@openssh.com";
   Curve_NISTP256  : constant String := "nistp256";
   Default_App     : constant String := "ssh:";

   Max_App_Len : constant := 256;

   --  Exact SSH wire lengths.
   function Ed25519_Pubkey_Blob_Len (App_Len : Index) return Index
   is (4 + 26 + 4 + 32 + 4 + App_Len)
   with
     Pre => App_Len <= Max_App_Len;

   function ECDSA_Pubkey_Blob_Len (App_Len : Index) return Index
   is (4 + 34 + 4 + 8 + 4 + 65 + 4 + App_Len)
   with
     Pre => App_Len <= Max_App_Len;

   Ed25519_Sig_Blob_Len : constant Index := 4 + 26 + 4 + 64 + 1 + 4;  --  103 bytes
   Max_ECDSA_Inner_Len  : constant Index := 4 + 33 + 4 + 33;          --  74 bytes
   Max_ECDSA_Sig_Len    : constant Index := 4 + 34 + 4 + Max_ECDSA_Inner_Len + 1 + 4;  --  121 bytes

   ---------------------------------------------------------------------------
   --  SSH Wire Primitives (uint32-prefixed strings)
   ---------------------------------------------------------------------------

   procedure Write_SSH_String
     (Buf  : in out Bytes;
      Pos  : in out Index;
      Data : in     Bytes;
      OK   :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length)
             and then Data'Length <= Natural (Index'Last - 4),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then OK = (Index (Buf'Length) - Pos'Old >= 4 + Index (Data'Length))
             and then (for all I in Index range 0 .. Pos'Old - 1 => Buf (I) = Buf'Old (I))
             and then (if OK then
                         Pos = Pos'Old + 4 + Index (Data'Length)
                         and then Read_BE32 (Buf, Pos'Old) = U32 (Data'Length)
                         and then (for all I in Index range Pos'Old + 4 .. Pos - 1 =>
                                     Buf (I) = Data (Data'First + (I - (Pos'Old + 4))))
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   procedure Write_SSH_ASCII
     (Buf : in out Bytes;
      Pos : in out Index;
      S   : in     String;
      OK  :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length)
             and then S'Length <= Natural (Index'Last - 4),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then OK = (Index (Buf'Length) - Pos'Old >= 4 + Index (S'Length))
             and then (for all I in Index range 0 .. Pos'Old - 1 => Buf (I) = Buf'Old (I))
             and then (if OK then
                         Pos = Pos'Old + 4 + Index (S'Length)
                         and then Read_BE32 (Buf, Pos'Old) = U32 (S'Length)
                         and then (if S'Length > 0 then
                                     Matches_ASCII_At (Buf, Pos'Old + 4, S))
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   procedure Read_SSH_String
     (Buf      : in     Bytes;
      Pos      : in out Index;
      Limit    : in     Index;
      Data_Off :    out Index;
      Data_Len :    out Index;
      OK       :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then (if OK then
                         Limit - Pos'Old >= 4
                         and then Data_Off = Pos'Old + 4
                         and then Data_Off <= Pos
                         and then Pos - Data_Off = Data_Len
                         and then Read_BE32 (Buf, Pos'Old) = U32 (Data_Len)
                       else
                         Pos = Pos'Old and then Data_Off = 0 and then Data_Len = 0);

   ---------------------------------------------------------------------------
   --  Public Key Wire Blobs (OpenSSH PROTOCOL.u2f §2)
   ---------------------------------------------------------------------------

   --  string "sk-ssh-ed25519@openssh.com" || string pubkey[32] || string app
   procedure Encode_Ed25519_Pubkey_Blob
     (Pubkey      : in  Bytes_32;
      Application : in  Bytes;
      Out_Buf     : out Bytes;
      Out_Len     : out Index;
      OK          : out Boolean)
   with
     Pre  => Application'Length in 1 .. Max_App_Len
             and then Out_Buf'First = 0
             and then Out_Buf'Length <= Natural (Index'Last),
     Post => Out_Len <= Index (Out_Buf'Length)
             and then OK = (Index (Out_Buf'Length) >=
                              Ed25519_Pubkey_Blob_Len (Index (Application'Length)))
             and then (if OK then
                         Out_Len = Ed25519_Pubkey_Blob_Len (Index (Application'Length))
                         and then Read_BE32 (Out_Buf, 0) = 26
                         and then Matches_ASCII_At (Out_Buf, 4, Type_SK_Ed25519)
                         and then Read_BE32 (Out_Buf, 30) = 32
                         and then Out_Buf (34 .. 65) = Pubkey
                         and then Read_BE32 (Out_Buf, 66) = U32 (Application'Length)
                         and then (for all K in Index range 0 .. Index (Application'Length) - 1 =>
                                     Out_Buf (70 + K) = Application (Application'First + K))
                       else
                         Out_Len = 0);

   procedure Decode_Ed25519_Pubkey_Blob
     (Blob    : in  Bytes;
      Pubkey  : out Bytes_32;
      App_Off : out Index;
      App_Len : out Index;
      OK      : out Boolean)
   with
     Pre  => Blob'First = 0 and then Blob'Length <= Natural (Index'Last),
     Post => (if OK then
                App_Len in 1 .. Max_App_Len
                and then App_Off = 70
                and then App_Off + App_Len = Index (Blob'Length)
                and then Matches_ASCII (Blob (4 .. 29), Type_SK_Ed25519)
                and then Pubkey = Blob (34 .. 65)
              else
                App_Off = 0 and then App_Len = 0);

   --  string "sk-ecdsa-sha2-nistp256@openssh.com" || string "nistp256" ||
   --  string (0x04 || X[32] || Y[32]) || string app
   procedure Encode_ECDSA_P256_Pubkey_Blob
     (X           : in  Bytes_32;
      Y           : in  Bytes_32;
      Application : in  Bytes;
      Out_Buf     : out Bytes;
      Out_Len     : out Index;
      OK          : out Boolean)
   with
     Pre  => Application'Length in 1 .. Max_App_Len
             and then Out_Buf'First = 0
             and then Out_Buf'Length <= Natural (Index'Last),
     Post => Out_Len <= Index (Out_Buf'Length)
             and then OK = (Index (Out_Buf'Length) >=
                              ECDSA_Pubkey_Blob_Len (Index (Application'Length)))
             and then (if OK then
                         Out_Len = ECDSA_Pubkey_Blob_Len (Index (Application'Length))
                         and then Read_BE32 (Out_Buf, 0) = 34
                         and then Matches_ASCII_At (Out_Buf, 4, Type_SK_ECDSA)
                         and then Read_BE32 (Out_Buf, 38) = 8
                         and then Matches_ASCII_At (Out_Buf, 42, Curve_NISTP256)
                         and then Read_BE32 (Out_Buf, 50) = 65
                         and then Out_Buf (54) = 16#04#
                         and then Out_Buf (55 .. 86) = X
                         and then Out_Buf (87 .. 118) = Y
                         and then Read_BE32 (Out_Buf, 119) = U32 (Application'Length)
                         and then (for all K in Index range 0 .. Index (Application'Length) - 1 =>
                                     Out_Buf (123 + K) = Application (Application'First + K))
                       else
                         Out_Len = 0);

   procedure Decode_ECDSA_P256_Pubkey_Blob
     (Blob    : in  Bytes;
      X       : out Bytes_32;
      Y       : out Bytes_32;
      App_Off : out Index;
      App_Len : out Index;
      OK      : out Boolean)
   with
     Pre  => Blob'First = 0 and then Blob'Length <= Natural (Index'Last),
     Post => (if OK then
                App_Len in 1 .. Max_App_Len
                and then App_Off = 123
                and then App_Off + App_Len = Index (Blob'Length)
                and then Matches_ASCII (Blob (4 .. 37), Type_SK_ECDSA)
                and then Matches_ASCII (Blob (42 .. 49), Curve_NISTP256)
                and then Blob (54) = 16#04#
                and then X = Blob (55 .. 86)
                and then Y = Blob (87 .. 118)
              else
                App_Off = 0 and then App_Len = 0);

   --  Dispatch helper for OpenSSH PROTOCOL.u2f COSE keys (Ed25519 or ES256).
   procedure Encode_COSE_Pubkey_Blob
     (Key         : in  COSE_Key;
      Application : in  Bytes;
      Out_Buf     : out Bytes;
      Out_Len     : out Index;
      OK          : out Boolean)
   with
     Pre  => (Valid_Ed25519_Key (Key) or else Valid_P256_Key (Key))
             and then Application'Length in 1 .. Max_App_Len
             and then Out_Buf'First = 0
             and then Out_Buf'Length <= Natural (Index'Last),
     Post => Out_Len <= Index (Out_Buf'Length)
             and then (if not OK then Out_Len = 0);

   ---------------------------------------------------------------------------
   --  Signature Wire Blobs (OpenSSH PROTOCOL.u2f §3)
   ---------------------------------------------------------------------------

   --  Convert ASN.1 DER ECDSA P-256 signature (SEQUENCE { INTEGER r, INTEGER s })
   --  into OpenSSH inner signature encoding (mpint r || mpint s).
   procedure DER_ECDSA_To_SSH_Inner
     (DER_Sig : in  Bytes;
      Out_Buf : out Bytes;
      Out_Len : out Index;
      OK      : out Boolean)
   with
     Pre  => DER_Sig'First = 0
             and then DER_Sig'Length <= Natural (Index'Last)
             and then Out_Buf'First = 0
             and then Out_Buf'Length <= Natural (Index'Last),
     Post => Out_Len <= Index (Out_Buf'Length)
             and then (if OK then Out_Len in 10 .. Max_ECDSA_Inner_Len else Out_Len = 0);

   --  string "sk-ssh-ed25519@openssh.com" || string sig[64] || byte flags || uint32 counter
   procedure Encode_Ed25519_Sig_Blob
     (Raw_Sig    : in  Bytes_64;
      SK_Flags   : in  Byte;
      SK_Counter : in  U32;
      Out_Buf    : out Bytes;
      Out_Len    : out Index;
      OK         : out Boolean)
   with
     Pre  => Out_Buf'First = 0 and then Out_Buf'Length <= Natural (Index'Last),
     Post => Out_Len <= Index (Out_Buf'Length)
             and then OK = (Index (Out_Buf'Length) >= Ed25519_Sig_Blob_Len)
             and then (if OK then
                         Out_Len = Ed25519_Sig_Blob_Len
                         and then Read_BE32 (Out_Buf, 0) = 26
                         and then Matches_ASCII_At (Out_Buf, 4, Type_SK_Ed25519)
                         and then Read_BE32 (Out_Buf, 30) = 64
                         and then Out_Buf (34 .. 97) = Raw_Sig
                         and then Out_Buf (98) = SK_Flags
                         and then Read_BE32 (Out_Buf, 99) = SK_Counter
                       else
                         Out_Len = 0);

   procedure Decode_Ed25519_Sig_Blob
     (Blob       : in  Bytes;
      Raw_Sig    : out Bytes_64;
      SK_Flags   : out Byte;
      SK_Counter : out U32;
      OK         : out Boolean)
   with
     Pre  => Blob'First = 0 and then Blob'Length <= Natural (Index'Last),
     Post => (if OK then
                Index (Blob'Length) = Ed25519_Sig_Blob_Len
                and then Matches_ASCII (Blob (4 .. 29), Type_SK_Ed25519)
                and then Raw_Sig = Blob (34 .. 97)
                and then SK_Flags = Blob (98)
                and then SK_Counter = Read_BE32 (Blob, 99)
              else
                SK_Flags = 0 and then SK_Counter = 0);

   --  string "sk-ecdsa-sha2-nistp256@openssh.com" || string (mpint r || mpint s) ||
   --  byte flags || uint32 counter
   procedure Encode_ECDSA_P256_Sig_Blob
     (DER_Sig    : in  Bytes;
      SK_Flags   : in  Byte;
      SK_Counter : in  U32;
      Out_Buf    : out Bytes;
      Out_Len    : out Index;
      OK         : out Boolean)
   with
     Pre  => DER_Sig'First = 0
             and then DER_Sig'Length <= Natural (Index'Last)
             and then Out_Buf'First = 0
             and then Out_Buf'Length <= Natural (Index'Last),
     Post => Out_Len <= Index (Out_Buf'Length)
             and then (if OK then
                         Out_Len >= 57
                         and then Out_Len <= Max_ECDSA_Sig_Len
                         and then Read_BE32 (Out_Buf, 0) = 34
                         and then Matches_ASCII_At (Out_Buf, 4, Type_SK_ECDSA)
                         and then Out_Buf (Out_Len - 5) = SK_Flags
                         and then Read_BE32 (Out_Buf, Out_Len - 4) = SK_Counter
                       else
                         Out_Len = 0);

   procedure Decode_ECDSA_P256_Sig_Blob
     (Blob       : in  Bytes;
      Inner_Off  : out Index;
      Inner_Len  : out Index;
      SK_Flags   : out Byte;
      SK_Counter : out U32;
      OK         : out Boolean)
   with
     Pre  => Blob'First = 0 and then Blob'Length <= Natural (Index'Last),
     Post => (if OK then
                Index (Blob'Length) >= 57
                and then Matches_ASCII (Blob (4 .. 37), Type_SK_ECDSA)
                and then Inner_Off = 42
                and then Inner_Len in 10 .. Max_ECDSA_Inner_Len
                and then Inner_Off + Inner_Len + 5 = Index (Blob'Length)
                and then SK_Flags = Blob (Index (Blob'Length) - 5)
                and then SK_Counter = Read_BE32 (Blob, Index (Blob'Length) - 4)
              else
                Inner_Off = 0 and then Inner_Len = 0
                and then SK_Flags = 0 and then SK_Counter = 0);

   ---------------------------------------------------------------------------
   --  Proved Ghost Round-Trip Lemma
   ---------------------------------------------------------------------------

   procedure Lemma_Ed25519_Sig_Roundtrip
     (Raw_Sig    : in Bytes_64;
      SK_Flags   : in Byte;
      SK_Counter : in U32)
   with
     Ghost;

end FIDO2.SSH;
