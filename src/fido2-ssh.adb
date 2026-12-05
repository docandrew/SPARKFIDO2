package body FIDO2.SSH with
  SPARK_Mode => On
is
   procedure Write_SSH_String
     (Buf  : in out Bytes;
      Pos  : in out Index;
      Data : in     Bytes;
      OK   :    out Boolean)
   is
      Len : constant Index := Index (Data'Length);
   begin
      if Index (Buf'Length) - Pos < 4 + Len then
         OK := False;
         return;
      end if;

      Write_BE32 (Buf, Pos, U32 (Len));
      if Len > 0 then
         Buf (Pos + 4 .. Pos + 4 + Len - 1) := Data;
      end if;
      Pos := Pos + 4 + Len;
      OK := True;
   end Write_SSH_String;

   procedure Write_SSH_ASCII
     (Buf : in out Bytes;
      Pos : in out Index;
      S   : in     String;
      OK  :    out Boolean)
   is
      Len   : constant Index := Index (S'Length);
      Start : constant Index := Pos;
   begin
      if Index (Buf'Length) - Pos < 4 + Len then
         OK := False;
         return;
      end if;

      Write_BE32 (Buf, Start, U32 (Len));
      if Len > 0 then
         Copy_ASCII_At (S, Buf, Start + 4);
      end if;
      Pos := Start + 4 + Len;
      OK := True;
   end Write_SSH_ASCII;

   procedure Read_SSH_String
     (Buf      : in     Bytes;
      Pos      : in out Index;
      Limit    : in     Index;
      Data_Off :    out Index;
      Data_Len :    out Index;
      OK       :    out Boolean)
   is
      Len32 : U32;
      Len   : Index;
   begin
      Data_Off := 0;
      Data_Len := 0;
      OK := False;

      if Limit - Pos < 4 then
         return;
      end if;

      Len32 := Read_BE32 (Buf, Pos);
      if Len32 > U32 (Index'Last) then
         return;
      end if;

      Len := Index (Len32);
      if Len > Limit - Pos - 4 then
         return;
      end if;

      Data_Off := Pos + 4;
      Data_Len := Len;
      Pos := Pos + 4 + Len;
      OK := True;
   end Read_SSH_String;

   procedure Encode_Ed25519_Pubkey_Blob
     (Pubkey      : in  Bytes_32;
      Application : in  Bytes;
      Out_Buf     : out Bytes;
      Out_Len     : out Index;
      OK          : out Boolean)
   is
      App_Len : constant Index := Index (Application'Length);
      Need    : constant Index := Ed25519_Pubkey_Blob_Len (App_Len);
      Pos     : Index := 0;
      Step    : Boolean;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      OK := False;

      if Index (Out_Buf'Length) < Need then
         return;
      end if;

      Write_SSH_ASCII (Out_Buf, Pos, Type_SK_Ed25519, Step);
      pragma Assert (Step and then Pos = 30);

      Write_SSH_String (Out_Buf, Pos, Pubkey, Step);
      pragma Assert (Step and then Pos = 66);

      Write_SSH_String (Out_Buf, Pos, Application, Step);
      pragma Assert (Step and then Pos = Need);

      Out_Len := Pos;
      OK := True;
   end Encode_Ed25519_Pubkey_Blob;

   procedure Decode_Ed25519_Pubkey_Blob
     (Blob    : in  Bytes;
      Pubkey  : out Bytes_32;
      App_Off : out Index;
      App_Len : out Index;
      OK      : out Boolean)
   is
      Len   : constant Index := Index (Blob'Length);
      Pos   : Index := 0;
      Off   : Index;
      SLen  : Index;
      Step  : Boolean;
   begin
      Pubkey := (others => 0);
      App_Off := 0;
      App_Len := 0;
      OK := False;

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen /= 26 then
         return;
      end if;
      if not Matches_ASCII (Blob (Off .. Off + 25), Type_SK_Ed25519) then
         return;
      end if;

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen /= 32 then
         return;
      end if;
      pragma Assert (Off = 34);
      Pubkey := Blob (34 .. 65);

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen < 1 or else SLen > Max_App_Len or else Pos /= Len then
         Pubkey := (others => 0);
         return;
      end if;
      pragma Assert (Off = 70);

      App_Off := Off;
      App_Len := SLen;
      OK := True;
   end Decode_Ed25519_Pubkey_Blob;

   procedure Encode_ECDSA_P256_Pubkey_Blob
     (X           : in  Bytes_32;
      Y           : in  Bytes_32;
      Application : in  Bytes;
      Out_Buf     : out Bytes;
      Out_Len     : out Index;
      OK          : out Boolean)
   is
      App_Len : constant Index := Index (Application'Length);
      Need    : constant Index := ECDSA_Pubkey_Blob_Len (App_Len);
      Point   : Bytes (0 .. 64) := (others => 0);
      Pos     : Index := 0;
      Step    : Boolean;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      OK := False;

      if Index (Out_Buf'Length) < Need then
         return;
      end if;

      Point (0)       := 16#04#;
      Point (1 .. 32) := X;
      Point (33 .. 64) := Y;

      Write_SSH_ASCII (Out_Buf, Pos, Type_SK_ECDSA, Step);
      pragma Assert (Step and then Pos = 38);
      pragma Assert (Matches_ASCII_At (Out_Buf, 4, Type_SK_ECDSA));

      Write_SSH_ASCII (Out_Buf, Pos, Curve_NISTP256, Step);
      pragma Assert (Step and then Pos = 50);
      pragma Assert (Matches_ASCII_At (Out_Buf, 4, Type_SK_ECDSA));
      pragma Assert (Matches_ASCII_At (Out_Buf, 42, Curve_NISTP256));

      Write_SSH_String (Out_Buf, Pos, Point, Step);
      pragma Assert (Step and then Pos = 119);
      pragma Assert (Matches_ASCII_At (Out_Buf, 4, Type_SK_ECDSA));
      pragma Assert (Matches_ASCII_At (Out_Buf, 42, Curve_NISTP256));
      pragma Assert (Out_Buf (54) = 16#04#);
      pragma Assert (Out_Buf (55 .. 86) = X);
      pragma Assert (Out_Buf (87 .. 118) = Y);

      Write_SSH_String (Out_Buf, Pos, Application, Step);
      pragma Assert (Step and then Pos = Need);

      Out_Len := Pos;
      OK := True;
   end Encode_ECDSA_P256_Pubkey_Blob;

   procedure Decode_ECDSA_P256_Pubkey_Blob
     (Blob    : in  Bytes;
      X       : out Bytes_32;
      Y       : out Bytes_32;
      App_Off : out Index;
      App_Len : out Index;
      OK      : out Boolean)
   is
      Len  : constant Index := Index (Blob'Length);
      Pos  : Index := 0;
      Off  : Index;
      SLen : Index;
      Step : Boolean;
   begin
      X := (others => 0);
      Y := (others => 0);
      App_Off := 0;
      App_Len := 0;
      OK := False;

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen /= 34 then
         return;
      end if;
      if not Matches_ASCII (Blob (Off .. Off + 33), Type_SK_ECDSA) then
         return;
      end if;

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen /= 8 then
         return;
      end if;
      if not Matches_ASCII (Blob (Off .. Off + 7), Curve_NISTP256) then
         return;
      end if;

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen /= 65 then
         return;
      end if;
      pragma Assert (Off = 54);
      if Blob (54) /= 16#04# then
         return;
      end if;
      X := Blob (55 .. 86);
      Y := Blob (87 .. 118);

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen < 1 or else SLen > Max_App_Len or else Pos /= Len then
         X := (others => 0);
         Y := (others => 0);
         return;
      end if;
      pragma Assert (Off = 123);

      App_Off := Off;
      App_Len := SLen;
      OK := True;
   end Decode_ECDSA_P256_Pubkey_Blob;

   procedure Encode_COSE_Pubkey_Blob
     (Key         : in  COSE_Key;
      Application : in  Bytes;
      Out_Buf     : out Bytes;
      Out_Len     : out Index;
      OK          : out Boolean)
   is
   begin
      if Valid_Ed25519_Key (Key) then
         Encode_Ed25519_Pubkey_Blob (Key.X (0 .. 31), Application, Out_Buf, Out_Len, OK);
      else
         Encode_ECDSA_P256_Pubkey_Blob
           (Key.X (0 .. 31), Key.Y (0 .. 31), Application, Out_Buf, Out_Len, OK);
      end if;
   end Encode_COSE_Pubkey_Blob;

   --  Parse one positive canonical ASN.1 DER INTEGER for P-256 (1..33 bytes).
   procedure Parse_DER_Positive_Int
     (Buf     : in     Bytes;
      Pos     : in out Index;
      Limit   : in     Index;
      Val_Off :    out Index;
      Val_Len :    out Index;
      OK      :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then (if OK then
                         Val_Len in 1 .. 33
                         and then Val_Off = Pos'Old + 2
                         and then Pos = Val_Off + Val_Len
                       else
                         Pos = Pos'Old and then Val_Off = 0 and then Val_Len = 0);

   procedure Parse_DER_Positive_Int
     (Buf     : in     Bytes;
      Pos     : in out Index;
      Limit   : in     Index;
      Val_Off :    out Index;
      Val_Len :    out Index;
      OK      :    out Boolean)
   is
      Int_Len : Index;
   begin
      Val_Off := 0;
      Val_Len := 0;
      OK := False;

      if Limit - Pos < 3 or else Buf (Pos) /= 16#02# then
         return;
      end if;

      Int_Len := Index (Buf (Pos + 1));
      if Int_Len < 1 or else Int_Len > 33 then
         return;
      end if;
      if Int_Len > Limit - Pos - 2 then
         return;
      end if;

      --  Reject negative values (MSB set without leading 0x00).
      if (Buf (Pos + 2) and 16#80#) /= 0 then
         return;
      end if;

      --  Reject non-minimal DER leading 0x00 (only allowed if next byte has MSB set).
      if Int_Len > 1 and then Buf (Pos + 2) = 0 and then (Buf (Pos + 3) and 16#80#) = 0 then
         return;
      end if;

      --  If 33 bytes long, leading byte MUST be 0x00 (magnitude fits in 32 bytes).
      if Int_Len = 33 and then Buf (Pos + 2) /= 0 then
         return;
      end if;

      Val_Off := Pos + 2;
      Val_Len := Int_Len;
      Pos := Pos + 2 + Int_Len;
      OK := True;
   end Parse_DER_Positive_Int;

   procedure DER_ECDSA_To_SSH_Inner
     (DER_Sig : in  Bytes;
      Out_Buf : out Bytes;
      Out_Len : out Index;
      OK      : out Boolean)
   is
      Len     : constant Index := Index (DER_Sig'Length);
      Pos     : Index;
      Seq_Len : Index;
      R_Off   : Index;
      R_Len   : Index;
      S_Off   : Index;
      S_Len   : Index;
      W_Pos   : Index := 0;
      Step    : Boolean;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      OK := False;

      if Len < 8 or else DER_Sig (0) /= 16#30# then
         return;
      end if;
      if (DER_Sig (1) and 16#80#) /= 0 then
         return;  --  P-256 DER SEQUENCE length is always short-form (<= 70)
      end if;

      Seq_Len := Index (DER_Sig (1));
      if Seq_Len > 70 or else 2 + Seq_Len /= Len then
         return;
      end if;

      Pos := 2;
      Parse_DER_Positive_Int (DER_Sig, Pos, Len, R_Off, R_Len, Step);
      if not Step then
         return;
      end if;

      Parse_DER_Positive_Int (DER_Sig, Pos, Len, S_Off, S_Len, Step);
      if not Step or else Pos /= Len then
         return;
      end if;

      --  Each positive canonical DER integer is already a valid OpenSSH mpint
      --  (except the value 0 which is invalid for ECDSA; reject r=0 or s=0).
      if (R_Len = 1 and then DER_Sig (R_Off) = 0)
        or else (S_Len = 1 and then DER_Sig (S_Off) = 0)
      then
         return;
      end if;

      if Index (Out_Buf'Length) < 4 + R_Len + 4 + S_Len then
         return;
      end if;

      Write_SSH_String (Out_Buf, W_Pos, DER_Sig (R_Off .. R_Off + R_Len - 1), Step);
      pragma Assert (Step and then W_Pos = 4 + R_Len);

      Write_SSH_String (Out_Buf, W_Pos, DER_Sig (S_Off .. S_Off + S_Len - 1), Step);
      pragma Assert (Step and then W_Pos = 4 + R_Len + 4 + S_Len);

      Out_Len := W_Pos;
      OK := True;
   end DER_ECDSA_To_SSH_Inner;

   procedure Encode_Ed25519_Sig_Blob
     (Raw_Sig    : in  Bytes_64;
      SK_Flags   : in  Byte;
      SK_Counter : in  U32;
      Out_Buf    : out Bytes;
      Out_Len    : out Index;
      OK         : out Boolean)
   is
      Pos  : Index := 0;
      Step : Boolean;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      OK := False;

      if Index (Out_Buf'Length) < Ed25519_Sig_Blob_Len then
         return;
      end if;

      Write_SSH_ASCII (Out_Buf, Pos, Type_SK_Ed25519, Step);
      pragma Assert (Step and then Pos = 30);

      Write_SSH_String (Out_Buf, Pos, Raw_Sig, Step);
      pragma Assert (Step and then Pos = 98);

      Out_Buf (98) := SK_Flags;
      Write_BE32 (Out_Buf, 99, SK_Counter);
      Out_Len := Ed25519_Sig_Blob_Len;
      OK := True;
   end Encode_Ed25519_Sig_Blob;

   procedure Decode_Ed25519_Sig_Blob
     (Blob       : in  Bytes;
      Raw_Sig    : out Bytes_64;
      SK_Flags   : out Byte;
      SK_Counter : out U32;
      OK         : out Boolean)
   is
      Len  : constant Index := Index (Blob'Length);
      Pos  : Index := 0;
      Off  : Index;
      SLen : Index;
      Step : Boolean;
   begin
      Raw_Sig := (others => 0);
      SK_Flags := 0;
      SK_Counter := 0;
      OK := False;

      if Len /= Ed25519_Sig_Blob_Len then
         return;
      end if;

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen /= 26 then
         return;
      end if;
      if not Matches_ASCII (Blob (Off .. Off + 25), Type_SK_Ed25519) then
         return;
      end if;

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen /= 64 then
         return;
      end if;
      pragma Assert (Off = 34 and then Pos = 98);

      Raw_Sig := Blob (34 .. 97);
      SK_Flags := Blob (98);
      SK_Counter := Read_BE32 (Blob, 99);
      OK := True;
   end Decode_Ed25519_Sig_Blob;

   procedure Encode_ECDSA_P256_Sig_Blob
     (DER_Sig    : in  Bytes;
      SK_Flags   : in  Byte;
      SK_Counter : in  U32;
      Out_Buf    : out Bytes;
      Out_Len    : out Index;
      OK         : out Boolean)
   is
      Inner     : Bytes (0 .. Max_ECDSA_Inner_Len - 1);
      Inner_Len : Index;
      Step      : Boolean;
      Need      : Index;
      Pos       : Index := 0;
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      OK := False;

      DER_ECDSA_To_SSH_Inner (DER_Sig, Inner, Inner_Len, Step);
      if not Step then
         return;
      end if;

      Need := 38 + 4 + Inner_Len + 1 + 4;
      if Index (Out_Buf'Length) < Need then
         return;
      end if;

      Write_SSH_ASCII (Out_Buf, Pos, Type_SK_ECDSA, Step);
      pragma Assert (Step and then Pos = 38);

      Write_SSH_String (Out_Buf, Pos, Inner (0 .. Inner_Len - 1), Step);
      pragma Assert (Step and then Pos = 42 + Inner_Len);

      Out_Buf (Pos) := SK_Flags;
      Write_BE32 (Out_Buf, Pos + 1, SK_Counter);
      Out_Len := Pos + 5;
      OK := True;
   end Encode_ECDSA_P256_Sig_Blob;

   procedure Decode_ECDSA_P256_Sig_Blob
     (Blob       : in  Bytes;
      Inner_Off  : out Index;
      Inner_Len  : out Index;
      SK_Flags   : out Byte;
      SK_Counter : out U32;
      OK         : out Boolean)
   is
      Len  : constant Index := Index (Blob'Length);
      Pos  : Index := 0;
      Off  : Index;
      SLen : Index;
      Step : Boolean;
   begin
      Inner_Off := 0;
      Inner_Len := 0;
      SK_Flags := 0;
      SK_Counter := 0;
      OK := False;

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen /= 34 then
         return;
      end if;
      if not Matches_ASCII (Blob (Off .. Off + 33), Type_SK_ECDSA) then
         return;
      end if;

      Read_SSH_String (Blob, Pos, Len, Off, SLen, Step);
      if not Step or else SLen < 10 or else SLen > Max_ECDSA_Inner_Len then
         return;
      end if;
      pragma Assert (Off = 42);

      if Len - Pos /= 5 then
         return;
      end if;

      Inner_Off := Off;
      Inner_Len := SLen;
      SK_Flags := Blob (Pos);
      SK_Counter := Read_BE32 (Blob, Pos + 1);
      OK := True;
   end Decode_ECDSA_P256_Sig_Blob;

   procedure Lemma_Ed25519_Sig_Roundtrip
     (Raw_Sig    : in Bytes_64;
      SK_Flags   : in Byte;
      SK_Counter : in U32)
   is
      Blob      : Bytes (0 .. Ed25519_Sig_Blob_Len - 1);
      Blob_Len  : Index;
      W_OK      : Boolean;
      R_OK      : Boolean;
      R_Sig     : Bytes_64;
      R_Flags   : Byte;
      R_Counter : U32;
   begin
      Encode_Ed25519_Sig_Blob (Raw_Sig, SK_Flags, SK_Counter, Blob, Blob_Len, W_OK);
      pragma Assert (W_OK and then Blob_Len = Ed25519_Sig_Blob_Len);
      Decode_Ed25519_Sig_Blob (Blob, R_Sig, R_Flags, R_Counter, R_OK);
      if R_OK then
         pragma Assert (R_Sig = Raw_Sig and then R_Flags = SK_Flags and then R_Counter = SK_Counter);
      end if;
   end Lemma_Ed25519_Sig_Roundtrip;

end FIDO2.SSH;
