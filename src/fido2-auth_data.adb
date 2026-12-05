with Interfaces;

package body FIDO2.Auth_Data with
  SPARK_Mode => On
is
   use type CBOR.Major_Type;
   procedure Decode_COSE_Key
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Key   :    out COSE_Key;
      OK    :    out Boolean)
   is
      Saved     : constant Index := Pos;
      Cur       : Index := Pos;
      Pairs     : Index;
      H_OK      : Boolean;
      Has_Kty   : Boolean := False;
      Has_Alg   : Boolean := False;
      Has_Crv   : Boolean := False;
      Has_Pub   : Boolean := False;
      Has_X     : Boolean := False;
      Has_Y     : Boolean := False;
      Kty       : U32 := 0;
      Alg       : Integer := 0;
      Crv       : U32 := 0;
      X_Len     : Index := 0;
      Y_Len     : Index := 0;
      Pub_Len   : Index := 0;
      Label     : Integer;
      Val_U     : U64;
      Val_I     : Integer;
      B_Off     : Index;
      B_Len     : Index;
      Item_OK   : Boolean;
   begin
      Key := Empty_COSE_Key;
      OK := False;

      CBOR.Decode_Map_Header (Buf, Cur, Limit, Pairs, H_OK);
      --  AKP (ML-DSA) requires 3 entries (1, 3, -1); OKP requires 4; EC2 requires 5.
      if not H_OK or else Pairs < 3 or else Pairs > 16 then
         return;
      end if;

      for I in Index range 1 .. Pairs loop
         pragma Loop_Invariant (Cur > Saved and then Cur <= Limit);
         pragma Loop_Invariant (not Key.Valid);
         pragma Loop_Invariant (X_Len in 0 | 32 | 48);
         pragma Loop_Invariant (Y_Len in 0 | 32 | 48);
         pragma Loop_Invariant (Pub_Len <= Max_ML_DSA_Pub_Len);

         CBOR.Decode_Int (Buf, Cur, Limit, Label, Item_OK);
         if not Item_OK then
            Key := Empty_COSE_Key;
            return;
         end if;

         case Label is
            when 1 =>  --  kty: OKP (1), EC2 (2), or AKP (7)
               if Has_Kty then
                  Key := Empty_COSE_Key;
                  return;
               end if;
               CBOR.Decode_Uint (Buf, Cur, Limit, Val_U, Item_OK);
               if not Item_OK
                 or else (Val_U /= U64 (COSE_Kty_OKP)
                          and then Val_U /= U64 (COSE_Kty_EC2)
                          and then Val_U /= U64 (COSE_Kty_AKP))
               then
                  Key := Empty_COSE_Key;
                  return;
               end if;
               Kty := U32 (Val_U);
               Has_Kty := True;

            when 3 =>  --  alg
               if Has_Alg then
                  Key := Empty_COSE_Key;
                  return;
               end if;
               CBOR.Decode_Int (Buf, Cur, Limit, Val_I, Item_OK);
               if not Item_OK then
                  Key := Empty_COSE_Key;
                  return;
               end if;
               Alg := Val_I;
               Has_Alg := True;

            when -1 =>
               --  For OKP/EC2, label -1 is crv (unsigned int: 1=P-256, 2=P-384, 6=Ed25519).
               --  For AKP (RFC 9881), label -1 is pub (byte string: ML-DSA raw public key).
               if Has_Crv or else Has_Pub or else Cur >= Limit then
                  Key := Empty_COSE_Key;
                  return;
               end if;

               declare
                  Next_MT : constant CBOR.Major_Type :=
                    CBOR.Major_Type (Interfaces.Shift_Right (Buf (Cur), 5));
               begin
                  if Next_MT = CBOR.MT_Unsigned then
                     CBOR.Decode_Uint (Buf, Cur, Limit, Val_U, Item_OK);
                     if not Item_OK
                       or else (Val_U /= U64 (COSE_Crv_P256)
                                and then Val_U /= U64 (COSE_Crv_P384)
                                and then Val_U /= U64 (COSE_Crv_Ed25519))
                     then
                        Key := Empty_COSE_Key;
                        return;
                     end if;
                     Crv := U32 (Val_U);
                     Has_Crv := True;
                  elsif Next_MT = CBOR.MT_Bytes then
                     CBOR.Decode_Bytes (Buf, Cur, Limit, B_Off, B_Len, Item_OK);
                     if not Item_OK
                       or else (B_Len /= ML_DSA_44_Pub_Len
                                and then B_Len /= ML_DSA_65_Pub_Len
                                and then B_Len /= ML_DSA_87_Pub_Len)
                     then
                        Key := Empty_COSE_Key;
                        return;
                     end if;
                     Key.Pub (0 .. B_Len - 1) := Buf (B_Off .. B_Off + B_Len - 1);
                     Pub_Len := B_Len;
                     Has_Pub := True;
                  else
                     Key := Empty_COSE_Key;
                     return;
                  end if;
               end;

            when -2 =>  --  x coordinate (32B for Ed25519/P-256, 48B for P-384)
               if Has_X then
                  Key := Empty_COSE_Key;
                  return;
               end if;
               CBOR.Decode_Bytes (Buf, Cur, Limit, B_Off, B_Len, Item_OK);
               if not Item_OK or else (B_Len /= 32 and then B_Len /= 48) then
                  Key := Empty_COSE_Key;
                  return;
               end if;
               Key.X (0 .. B_Len - 1) := Buf (B_Off .. B_Off + B_Len - 1);
               X_Len := B_Len;
               Has_X := True;

            when -3 =>  --  y coordinate (32B for P-256, 48B for P-384)
               if Has_Y then
                  Key := Empty_COSE_Key;
                  return;
               end if;
               CBOR.Decode_Bytes (Buf, Cur, Limit, B_Off, B_Len, Item_OK);
               if not Item_OK or else (B_Len /= 32 and then B_Len /= 48) then
                  Key := Empty_COSE_Key;
                  return;
               end if;
               Key.Y (0 .. B_Len - 1) := Buf (B_Off .. B_Off + B_Len - 1);
               Y_Len := B_Len;
               Has_Y := True;

            when others =>
               CBOR.Skip_Item (Buf, Cur, Limit, Item_OK);
               if not Item_OK then
                  Key := Empty_COSE_Key;
                  return;
               end if;
         end case;
      end loop;

      if not (Has_Kty and then Has_Alg) then
         Key := Empty_COSE_Key;
         return;
      end if;

      if Kty = COSE_Kty_OKP then
         if Alg /= -8
           or else not Has_Crv
           or else Crv /= COSE_Crv_Ed25519
           or else not Has_X
           or else X_Len /= 32
           or else Has_Y
           or else Has_Pub
         then
            Key := Empty_COSE_Key;
            return;
         end if;
         Key.Key_Type  := COSE_Kty_OKP;
         Key.Alg       := -8;
         Key.Crv       := COSE_Crv_Ed25519;
         Key.Coord_Len := 32;
         Key.Has_Y     := False;
         Key.Pub_Len   := 0;
         Key.Valid     := True;
         Pos := Cur;
         OK := True;

      elsif Kty = COSE_Kty_EC2 then
         if not Has_Crv or else not Has_X or else not Has_Y or else Has_Pub then
            Key := Empty_COSE_Key;
            return;
         end if;

         if Crv = COSE_Crv_P256 then
            if (Alg /= -7 and then Alg /= -25) or else X_Len /= 32 or else Y_Len /= 32 then
               Key := Empty_COSE_Key;
               return;
            end if;
            Key.Key_Type  := COSE_Kty_EC2;
            Key.Alg       := Alg;
            Key.Crv       := COSE_Crv_P256;
            Key.Coord_Len := 32;
            Key.Has_Y     := True;
            Key.Pub_Len   := 0;
            Key.Valid     := True;
            Pos := Cur;
            OK := True;
         elsif Crv = COSE_Crv_P384 then
            if Alg /= -35 or else X_Len /= 48 or else Y_Len /= 48 then
               Key := Empty_COSE_Key;
               return;
            end if;
            Key.Key_Type  := COSE_Kty_EC2;
            Key.Alg       := -35;
            Key.Crv       := COSE_Crv_P384;
            Key.Coord_Len := 48;
            Key.Has_Y     := True;
            Key.Pub_Len   := 0;
            Key.Valid     := True;
            Pos := Cur;
            OK := True;
         else
            Key := Empty_COSE_Key;
            return;
         end if;

      elsif Kty = COSE_Kty_AKP then
         if (Alg /= -48 and then Alg /= -49 and then Alg /= -50)
           or else not Has_Pub
           or else Has_Crv
           or else Has_X
           or else Has_Y
           or else Pub_Len /= Expected_ML_DSA_Pub_Len (Alg)
         then
            Key := Empty_COSE_Key;
            return;
         end if;
         Key.Key_Type  := COSE_Kty_AKP;
         Key.Alg       := Alg;
         Key.Crv       := 0;
         Key.Coord_Len := 0;
         Key.Has_Y     := False;
         Key.Pub_Len   := Pub_Len;
         Key.Valid     := True;
         Pos := Cur;
         OK := True;

      else
         Key := Empty_COSE_Key;
      end if;
   end Decode_COSE_Key;

   procedure Encode_COSE_P256_Key
     (Buf : in out Bytes;
      Pos : in out Index;
      Alg : in     Integer;
      X   : in     Bytes_32;
      Y   : in     Bytes_32;
      OK  :    out Boolean)
   is
      Saved : constant Index := Pos;
      Cur   : Index := Pos;
      Step  : Boolean;
   begin
      OK := False;

      --  CTAP2 canonical CBOR integer key ordering:
      --  unsigned 1 (0x01), 3 (0x03), then negative -1 (0x20), -2 (0x21), -3 (0x22).
      CBOR.Encode_Map_Header (Buf, Cur, 5, Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Uint (Buf, Cur, 1, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Uint (Buf, Cur, U64 (COSE_Kty_EC2), Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Uint (Buf, Cur, 3, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Int (Buf, Cur, Alg, Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Int (Buf, Cur, -1, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Uint (Buf, Cur, U64 (COSE_Crv_P256), Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Int (Buf, Cur, -2, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Bytes (Buf, Cur, X, Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Int (Buf, Cur, -3, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Bytes (Buf, Cur, Y, Step);
      if not Step then
         return;
      end if;

      pragma Assert (Cur > Saved);
      Pos := Cur;
      OK := True;
   end Encode_COSE_P256_Key;

   procedure Encode_COSE_P384_Key
     (Buf : in out Bytes;
      Pos : in out Index;
      X   : in     Bytes_48;
      Y   : in     Bytes_48;
      OK  :    out Boolean)
   is
      Saved : constant Index := Pos;
      Cur   : Index := Pos;
      Step  : Boolean;
   begin
      OK := False;

      CBOR.Encode_Map_Header (Buf, Cur, 5, Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Uint (Buf, Cur, 1, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Uint (Buf, Cur, U64 (COSE_Kty_EC2), Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Uint (Buf, Cur, 3, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Int (Buf, Cur, -35, Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Int (Buf, Cur, -1, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Uint (Buf, Cur, U64 (COSE_Crv_P384), Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Int (Buf, Cur, -2, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Bytes (Buf, Cur, X, Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Int (Buf, Cur, -3, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Bytes (Buf, Cur, Y, Step);
      if not Step then
         return;
      end if;

      pragma Assert (Cur > Saved);
      Pos := Cur;
      OK := True;
   end Encode_COSE_P384_Key;

   procedure Encode_COSE_AKP_Key
     (Buf : in out Bytes;
      Pos : in out Index;
      Alg : in     Integer;
      Pub : in     Bytes;
      OK  :    out Boolean)
   is
      Saved : constant Index := Pos;
      Cur   : Index := Pos;
      Step  : Boolean;
   begin
      OK := False;

      --  Canonical CBOR key order: 1 (kty=7), 3 (alg), -1 (pub bstr).
      CBOR.Encode_Map_Header (Buf, Cur, 3, Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Uint (Buf, Cur, 1, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Uint (Buf, Cur, U64 (COSE_Kty_AKP), Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Uint (Buf, Cur, 3, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Int (Buf, Cur, Alg, Step);
      if not Step then
         return;
      end if;

      CBOR.Encode_Int (Buf, Cur, -1, Step);
      if not Step then
         return;
      end if;
      CBOR.Encode_Bytes (Buf, Cur, Pub, Step);
      if not Step then
         return;
      end if;

      pragma Assert (Cur > Saved);
      Pos := Cur;
      OK := True;
   end Encode_COSE_AKP_Key;

   procedure Parse_At
     (Buf  : in  Bytes;
      Off  : in  Index;
      Len  : in  Index;
      Info : out Auth_Data_Info;
      OK   : out Boolean)
   is
      Limit : constant Index := Off + Len;
      Pos   : Index;
      Flags : Auth_Flags;
      Step  : Boolean;
   begin
      Info := Empty_Auth_Data;
      OK := False;

      if Len < Min_Auth_Data_Len then
         return;
      end if;

      Flags := Decode_Flags (Buf (Off + 32));
      Info.RP_ID_Hash := Buf (Off .. Off + 31);
      Info.Flags      := Flags;
      Info.Sign_Count := Read_BE32 (Buf, Off + 33);
      Pos := Off + Min_Auth_Data_Len;

      if Flags.AT_Present then
         if Len < 55 then
            Info := Empty_Auth_Data;
            return;
         end if;

         declare
            Cred_Len : constant Index := Index (Read_BE16 (Buf, Off + 53));
         begin
            if Cred_Len > Max_Cred_ID_Len or else Cred_Len > Len - 55 then
               Info := Empty_Auth_Data;
               return;
            end if;

            Info.Has_Attested := True;
            Info.AAGUID       := Buf (Off + 37 .. Off + 52);
            Info.Cred_ID_Len  := Cred_Len;
            if Cred_Len > 0 then
               Info.Cred_ID (0 .. Cred_Len - 1) := Buf (Off + 55 .. Off + 55 + Cred_Len - 1);
            end if;

            Pos := Off + 55 + Cred_Len;
            Decode_COSE_Key (Buf, Pos, Limit, Info.Public_Key, Step);
            if not Step then
               Info := Empty_Auth_Data;
               return;
            end if;
         end;
      end if;

      if Flags.ED_Present then
         declare
            Ext_Start : constant Index := Pos;
            Pairs     : Index;
            Scan_Pos  : Index := Pos;
         begin
            --  Extension data MUST be a canonical CBOR map consuming the exact
            --  remainder of authenticatorData.
            CBOR.Decode_Map_Header (Buf, Scan_Pos, Limit, Pairs, Step);
            if not Step or else Scan_Pos > Limit then
               Info := Empty_Auth_Data;
               return;
            end if;
            pragma Unreferenced (Pairs);

            Scan_Pos := Ext_Start;
            CBOR.Skip_Item (Buf, Scan_Pos, Limit, Step);
            if not Step or else Scan_Pos /= Limit then
               Info := Empty_Auth_Data;
               return;
            end if;

            Info.Has_Ext    := True;
            Info.Ext_Offset := Ext_Start - Off;
            Info.Ext_Len    := Limit - Ext_Start;
         end;
      else
         if Pos /= Limit then
            Info := Empty_Auth_Data;
            return;
         end if;
      end if;

      Info.Valid := True;
      OK := True;
   end Parse_At;

   procedure Parse
     (Data : in  Bytes;
      Info : out Auth_Data_Info;
      OK   : out Boolean)
   is
   begin
      Parse_At (Data, 0, Index (Data'Length), Info, OK);
   end Parse;

end FIDO2.Auth_Data;
