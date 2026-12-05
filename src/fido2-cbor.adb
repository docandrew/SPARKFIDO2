package body FIDO2.CBOR with
  SPARK_Mode => On
is
   --  Helper converting bounded U64 to Index while bridging bitvector <= to
   --  integer <= cleanly for SMT solvers.
   procedure U64_To_Bounded_Index
     (Val : in     U64;
      Max : in     Index;
      Res :    out Index;
      OK  :    out Boolean)
   with
     Post => OK = (Val <= U64 (Index'Last) and then Index (Val) <= Max)
             and then (if OK then
                         Res = Index (Val) and then Res <= Max and then U64 (Res) = Val
                       else
                         Res = 0);

   procedure Encode_String_Kind
     (Buf   : in out Bytes;
      Pos   : in out Index;
      Major : in     Major_Type;
      Data  : in     Bytes;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length)
             and then Data'Length <= Natural (Index'Last)
             and then (Major = MT_Bytes or else Major = MT_Text),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then OK =
               (Index (Buf'Length) - Pos'Old >= Encoded_Head_Len (U64 (Data'Length))
                and then Index (Buf'Length) - Pos'Old -
                           Encoded_Head_Len (U64 (Data'Length)) >= Index (Data'Length))
             and then Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then
                         Pos = Pos'Old + Encoded_Head_Len (U64 (Data'Length)) +
                                 Index (Data'Length)
                         and then Canonical_Head_At (Buf, Pos'Old, Major, U64 (Data'Length))
                         and then (for all K in Index range 0 .. Index (Data'Length) - 1 =>
                                     Buf (Pos'Old + Encoded_Head_Len (U64 (Data'Length)) + K) =
                                       Data (Data'First + K))
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   procedure Decode_String_Kind
     (Buf      : in     Bytes;
      Pos      : in out Index;
      Limit    : in     Index;
      Expected : in     Major_Type;
      Data_Off :    out Index;
      Data_Len :    out Index;
      OK       :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length)
             and then (Expected = MT_Bytes or else Expected = MT_Text),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then OK =
               (Head_Well_Formed (Buf, Pos'Old, Limit)
                and then Major_Type (Interfaces.Shift_Right (Buf (Pos'Old), 5)) = Expected
                and then Head_Arg (Buf, Pos'Old, Limit) <= U64 (Index'Last)
                and then Index (Head_Arg (Buf, Pos'Old, Limit)) <=
                           Limit - Pos'Old -
                             Encoded_Head_Len (Head_Arg (Buf, Pos'Old, Limit)))
             and then (if OK then
                         Pos > Pos'Old
                         and then Data_Off = Pos'Old + Encoded_Head_Len (U64 (Data_Len))
                         and then Data_Off <= Pos
                         and then Pos - Data_Off = Data_Len
                         and then Canonical_Head_At (Buf, Pos'Old, Expected, U64 (Data_Len))
                       else
                         Pos = Pos'Old and then Data_Off = 0 and then Data_Len = 0);

   procedure U64_To_Bounded_Index
     (Val : in     U64;
      Max : in     Index;
      Res :    out Index;
      OK  :    out Boolean)
   is
      V : Index;
   begin
      if Val > U64 (Index'Last) then
         Res := 0;
         OK := False;
         return;
      end if;
      V := Index (Val);
      if V > Max then
         Res := 0;
         OK := False;
         return;
      end if;
      Res := V;
      OK := True;
   end U64_To_Bounded_Index;

   procedure Encode_Head
     (Buf   : in out Bytes;
      Pos   : in out Index;
      Major : in     Major_Type;
      Arg   : in     U64;
      OK    :    out Boolean)
   is
      Need : constant Index := Encoded_Head_Len (Arg);
   begin
      if Index (Buf'Length) - Pos < Need then
         OK := False;
         return;
      end if;

      Buf (Pos) := Canonical_First_Byte (Major, Arg);
      if Arg <= 23 then
         null;
      elsif Arg <= 16#FF# then
         Buf (Pos + 1) := Byte (Arg);
      elsif Arg <= 16#FFFF# then
         Write_BE16 (Buf, Pos + 1, U16 (Arg));
      elsif Arg <= 16#FFFF_FFFF# then
         Write_BE32 (Buf, Pos + 1, U32 (Arg));
      else
         Write_BE64 (Buf, Pos + 1, Arg);
      end if;

      Pos := Pos + Need;
      OK := True;
   end Encode_Head;

   procedure Decode_Head
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Major :    out Major_Type;
      Arg   :    out U64;
      OK    :    out Boolean)
   is
      First : Byte;
      M     : Major_Type;
      AI    : Byte;
      V     : U64;
   begin
      Major := 0;
      Arg := 0;
      OK := False;

      if Pos >= Limit then
         return;
      end if;

      First := Buf (Pos);
      M := Major_Type (Interfaces.Shift_Right (First, 5));
      AI := First and 16#1F#;

      if AI <= 23 then
         Major := M;
         Arg := U64 (AI);
         Pos := Pos + 1;
         OK := True;
      elsif AI = 24 then
         if Limit - Pos < 2 then
            return;
         end if;
         V := U64 (Buf (Pos + 1));
         if V < 24 then
            return;  --  non-canonical
         end if;
         Major := M;
         Arg := V;
         Pos := Pos + 2;
         OK := True;
      elsif AI = 25 then
         if Limit - Pos < 3 then
            return;
         end if;
         V := U64 (Read_BE16 (Buf, Pos + 1));
         if V < 16#100# then
            return;  --  non-canonical
         end if;
         Major := M;
         Arg := V;
         Pos := Pos + 3;
         OK := True;
      elsif AI = 26 then
         if Limit - Pos < 5 then
            return;
         end if;
         V := U64 (Read_BE32 (Buf, Pos + 1));
         if V < 16#1_0000# then
            return;  --  non-canonical
         end if;
         Major := M;
         Arg := V;
         Pos := Pos + 5;
         OK := True;
      elsif AI = 27 then
         if Limit - Pos < 9 then
            return;
         end if;
         V := Read_BE64 (Buf, Pos + 1);
         if V < 16#1_0000_0000# then
            return;  --  non-canonical
         end if;
         Major := M;
         Arg := V;
         Pos := Pos + 9;
         OK := True;
      else
         --  AI 28..31: reserved or indefinite length (rejected).
         return;
      end if;
   end Decode_Head;

   procedure Encode_Uint
     (Buf : in out Bytes;
      Pos : in out Index;
      Val : in     U64;
      OK  :    out Boolean)
   is
   begin
      Encode_Head (Buf, Pos, MT_Unsigned, Val, OK);
   end Encode_Uint;

   procedure Encode_Negint
     (Buf : in out Bytes;
      Pos : in out Index;
      N   : in     U64;
      OK  :    out Boolean)
   is
   begin
      Encode_Head (Buf, Pos, MT_Negative, N, OK);
   end Encode_Negint;

   procedure Encode_Int
     (Buf : in out Bytes;
      Pos : in out Index;
      Val : in     Integer;
      OK  :    out Boolean)
   is
   begin
      if Val >= 0 then
         Encode_Head (Buf, Pos, MT_Unsigned, U64 (Val), OK);
      else
         Encode_Head (Buf, Pos, MT_Negative, U64 (-1 - Val), OK);
      end if;
   end Encode_Int;

   procedure Encode_Bool
     (Buf : in out Bytes;
      Pos : in out Index;
      Val : in     Boolean;
      OK  :    out Boolean)
   is
   begin
      Encode_Head (Buf, Pos, MT_Simple, (if Val then Simple_True else Simple_False), OK);
   end Encode_Bool;

   procedure Encode_String_Kind
     (Buf   : in out Bytes;
      Pos   : in out Index;
      Major : in     Major_Type;
      Data  : in     Bytes;
      OK    :    out Boolean)
   is
      Len      : constant Index := Index (Data'Length);
      Head_Len : constant Index := Encoded_Head_Len (U64 (Len));
      Start    : constant Index := Pos;
      H_OK     : Boolean;
   begin
      if Index (Buf'Length) - Pos < Head_Len then
         OK := False;
         return;
      end if;
      if Index (Buf'Length) - Pos - Head_Len < Len then
         OK := False;
         return;
      end if;

      Encode_Head (Buf, Pos, Major, U64 (Len), H_OK);
      pragma Assert (H_OK and then Pos = Start + Head_Len);

      if Len > 0 then
         Buf (Pos .. Pos + Len - 1) := Data;
         Pos := Pos + Len;
      end if;
      OK := True;
   end Encode_String_Kind;

   procedure Encode_Bytes
     (Buf  : in out Bytes;
      Pos  : in out Index;
      Data : in     Bytes;
      OK   :    out Boolean)
   is
   begin
      Encode_String_Kind (Buf, Pos, MT_Bytes, Data, OK);
   end Encode_Bytes;

   procedure Encode_Text
     (Buf  : in out Bytes;
      Pos  : in out Index;
      Data : in     Bytes;
      OK   :    out Boolean)
   is
   begin
      Encode_String_Kind (Buf, Pos, MT_Text, Data, OK);
   end Encode_Text;

   procedure Encode_Text_ASCII
     (Buf : in out Bytes;
      Pos : in out Index;
      S   : in     String;
      OK  :    out Boolean)
   is
      Len      : constant Index := Index (S'Length);
      Head_Len : constant Index := Encoded_Head_Len (U64 (Len));
      Start    : constant Index := Pos;
      H_OK     : Boolean;
   begin
      if Index (Buf'Length) - Pos < Head_Len then
         OK := False;
         return;
      end if;
      if Index (Buf'Length) - Pos - Head_Len < Len then
         OK := False;
         return;
      end if;

      Encode_Head (Buf, Pos, MT_Text, U64 (Len), H_OK);
      pragma Assert (H_OK and then Pos = Start + Head_Len);

      if S'Length > 0 then
         Copy_ASCII_At (S, Buf, Start + Head_Len);
         Pos := Start + Head_Len + Len;
      end if;
      OK := True;
   end Encode_Text_ASCII;

   procedure Encode_Array_Header
     (Buf   : in out Bytes;
      Pos   : in out Index;
      Count : in     U64;
      OK    :    out Boolean)
   is
   begin
      Encode_Head (Buf, Pos, MT_Array, Count, OK);
   end Encode_Array_Header;

   procedure Encode_Map_Header
     (Buf   : in out Bytes;
      Pos   : in out Index;
      Pairs : in     U64;
      OK    :    out Boolean)
   is
   begin
      Encode_Head (Buf, Pos, MT_Map, Pairs, OK);
   end Encode_Map_Header;

   procedure Decode_Uint
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Val   :    out U64;
      OK    :    out Boolean)
   is
      Saved : constant Index := Pos;
      Major : Major_Type;
      Arg   : U64;
      H_OK  : Boolean;
   begin
      Val := 0;
      OK := False;
      Decode_Head (Buf, Pos, Limit, Major, Arg, H_OK);
      if not H_OK or else Major /= MT_Unsigned then
         Pos := Saved;
         return;
      end if;
      Val := Arg;
      OK := True;
   end Decode_Uint;

   procedure Decode_Negint
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      N     :    out U64;
      OK    :    out Boolean)
   is
      Saved : constant Index := Pos;
      Major : Major_Type;
      Arg   : U64;
      H_OK  : Boolean;
   begin
      N := 0;
      OK := False;
      Decode_Head (Buf, Pos, Limit, Major, Arg, H_OK);
      if not H_OK or else Major /= MT_Negative then
         Pos := Saved;
         return;
      end if;
      N := Arg;
      OK := True;
   end Decode_Negint;

   procedure Decode_Int
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Val   :    out Integer;
      OK    :    out Boolean)
   is
      Saved : constant Index := Pos;
      Major : Major_Type;
      Arg   : U64;
      H_OK  : Boolean;
   begin
      Val := 0;
      OK := False;
      Decode_Head (Buf, Pos, Limit, Major, Arg, H_OK);
      if not H_OK then
         Pos := Saved;
         return;
      end if;

      if Major = MT_Unsigned then
         if Arg > U64 (Integer'Last) then
            Pos := Saved;
            return;
         end if;
         Val := Integer (Arg);
         OK := True;
      elsif Major = MT_Negative then
         if Arg > U64 (Integer'Last - 1) then
            Pos := Saved;
            return;
         end if;
         Val := -1 - Integer (Arg);
         OK := True;
      else
         Pos := Saved;
      end if;
   end Decode_Int;

   procedure Decode_Bool
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Val   :    out Boolean;
      OK    :    out Boolean)
   is
      Saved : constant Index := Pos;
      Major : Major_Type;
      Arg   : U64;
      H_OK  : Boolean;
   begin
      Val := False;
      OK := False;
      Decode_Head (Buf, Pos, Limit, Major, Arg, H_OK);
      if not H_OK or else Major /= MT_Simple then
         Pos := Saved;
         return;
      end if;

      if Arg = Simple_False then
         Val := False;
         OK := True;
      elsif Arg = Simple_True then
         Val := True;
         OK := True;
      else
         Pos := Saved;
      end if;
   end Decode_Bool;

   procedure Decode_String_Kind
     (Buf      : in     Bytes;
      Pos      : in out Index;
      Limit    : in     Index;
      Expected : in     Major_Type;
      Data_Off :    out Index;
      Data_Len :    out Index;
      OK       :    out Boolean)
   is
      Saved : constant Index := Pos;
      Major : Major_Type;
      Arg   : U64;
      H_OK  : Boolean;
      Len   : Index;
      L_OK  : Boolean;
   begin
      Data_Off := 0;
      Data_Len := 0;
      OK := False;

      Decode_Head (Buf, Pos, Limit, Major, Arg, H_OK);
      if not H_OK or else Major /= Expected then
         Pos := Saved;
         return;
      end if;

      U64_To_Bounded_Index (Arg, Limit - Pos, Len, L_OK);
      if not L_OK then
         Pos := Saved;
         return;
      end if;

      Data_Off := Pos;
      Data_Len := Len;
      Pos := Pos + Len;
      OK := True;
   end Decode_String_Kind;

   procedure Decode_Bytes
     (Buf      : in     Bytes;
      Pos      : in out Index;
      Limit    : in     Index;
      Data_Off :    out Index;
      Data_Len :    out Index;
      OK       :    out Boolean)
   is
   begin
      Decode_String_Kind (Buf, Pos, Limit, MT_Bytes, Data_Off, Data_Len, OK);
   end Decode_Bytes;

   procedure Decode_Text
     (Buf      : in     Bytes;
      Pos      : in out Index;
      Limit    : in     Index;
      Data_Off :    out Index;
      Data_Len :    out Index;
      OK       :    out Boolean)
   is
   begin
      Decode_String_Kind (Buf, Pos, Limit, MT_Text, Data_Off, Data_Len, OK);
   end Decode_Text;

   procedure Decode_Array_Header
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Count :    out Index;
      OK    :    out Boolean)
   is
      Saved : constant Index := Pos;
      Major : Major_Type;
      Arg   : U64;
      H_OK  : Boolean;
      Cnt   : Index;
      C_OK  : Boolean;
   begin
      Count := 0;
      OK := False;
      Decode_Head (Buf, Pos, Limit, Major, Arg, H_OK);
      if not H_OK or else Major /= MT_Array then
         Pos := Saved;
         return;
      end if;

      U64_To_Bounded_Index (Arg, Limit - Pos, Cnt, C_OK);
      if not C_OK then
         Pos := Saved;
         return;
      end if;

      Count := Cnt;
      pragma Assert (U64 (Count) = Arg);
      OK := True;
   end Decode_Array_Header;

   procedure Decode_Map_Header
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Pairs :    out Index;
      OK    :    out Boolean)
   is
      Saved : constant Index := Pos;
      Major : Major_Type;
      Arg   : U64;
      H_OK  : Boolean;
      Cnt   : Index;
      C_OK  : Boolean;
   begin
      Pairs := 0;
      OK := False;
      Decode_Head (Buf, Pos, Limit, Major, Arg, H_OK);
      if not H_OK or else Major /= MT_Map then
         Pos := Saved;
         return;
      end if;

      U64_To_Bounded_Index (Arg, (Limit - Pos) / 2, Cnt, C_OK);
      if not C_OK then
         Pos := Saved;
         return;
      end if;

      Pairs := Cnt;
      OK := True;
   end Decode_Map_Header;

   procedure Skip_Item
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      OK    :    out Boolean)
   is
      subtype Depth_Range is Natural range 0 .. Max_Skip_Depth;
      subtype Stack_Index is Positive range 1 .. Max_Skip_Depth;
      type Pending_Array is array (Stack_Index) of Index;

      Saved : constant Index := Pos;
      Cur   : Index := Pos;
      Stack : Pending_Array := (others => 0);
      Top   : Depth_Range := 1;
      Major : Major_Type;
      Arg   : U64;
      H_OK  : Boolean;
      Len   : Index;
      L_OK  : Boolean;
   begin
      OK := False;
      Stack (1) := 1;

      for Step in 1 .. Max_Skip_Steps loop
         pragma Loop_Invariant (Cur >= Saved and then Cur <= Limit);
         pragma Loop_Invariant (Pos = Saved);
         pragma Loop_Invariant (Top in 1 .. Max_Skip_Depth);
         pragma Loop_Invariant (Stack (Top) >= 1);
         pragma Loop_Invariant (if Step > 1 then Cur > Saved);

         Decode_Head (Buf, Cur, Limit, Major, Arg, H_OK);
         if not H_OK then
            return;
         end if;

         --  Consume one pending item from the current frame.
         Stack (Top) := Stack (Top) - 1;

         case Major is
            when MT_Unsigned | MT_Negative =>
               null;

            when MT_Bytes | MT_Text =>
               U64_To_Bounded_Index (Arg, Limit - Cur, Len, L_OK);
               if not L_OK then
                  return;
               end if;
               Cur := Cur + Len;

            when MT_Array =>
               U64_To_Bounded_Index (Arg, Limit - Cur, Len, L_OK);
               if not L_OK then
                  return;
               end if;
               if Len > 0 then
                  if Top = Max_Skip_Depth then
                     return;
                  end if;
                  Top := Top + 1;
                  Stack (Top) := Len;
               end if;

            when MT_Map =>
               U64_To_Bounded_Index (Arg, (Limit - Cur) / 2, Len, L_OK);
               if not L_OK then
                  return;
               end if;
               if Len > 0 then
                  if Top = Max_Skip_Depth then
                     return;
                  end if;
                  Top := Top + 1;
                  Stack (Top) := Len * 2;
               end if;

            when MT_Tag =>
               if Top = Max_Skip_Depth then
                  return;
               end if;
               Top := Top + 1;
               Stack (Top) := 1;

            when MT_Simple =>
               --  In CTAP2 canonical CBOR, only simple values 20..23 (false,
               --  true, null, undefined) are valid; reject floats / others.
               if Arg < Simple_False or else Arg > Simple_Undef then
                  return;
               end if;
         end case;

         --  Pop any completed container frames.
         while Top > 0 and then Stack (Top) = 0 loop
            pragma Loop_Invariant (Top in 1 .. Max_Skip_Depth);
            Top := Top - 1;
         end loop;

         if Top = 0 then
            Pos := Cur;
            OK := True;
            return;
         end if;
      end loop;

      --  Step budget exhausted on a hostile or excessively large item.
      OK := False;
   end Skip_Item;

   ---------------------------------------------------------------------------
   --  Proved Ghost Round-Trip Lemmas
   ---------------------------------------------------------------------------

   procedure Lemma_Head_Unique
     (Buf    : Bytes;
      Off    : Index;
      M1, M2 : Major_Type;
      A1, A2 : U64)
   is
      B1 : constant Byte := Canonical_First_Byte (M1, A1);
      B2 : constant Byte := Canonical_First_Byte (M2, A2);
   begin
      pragma Assert (B1 = B2);
      pragma Assert (Interfaces.Shift_Right (B1, 5) = Byte (M1));
      pragma Assert (Interfaces.Shift_Right (B2, 5) = Byte (M2));
      pragma Assert (M1 = M2);
      pragma Assert ((B1 and 16#1F#) = (B2 and 16#1F#));
   end Lemma_Head_Unique;

   procedure Lemma_Head_Roundtrip
     (Buf   : in out Bytes;
      Off   : in     Index;
      Major : in     Major_Type;
      Arg   : in     U64)
   is
      Write_Pos : Index := Off;
      Read_Pos  : Index := Off;
      W_OK      : Boolean;
      R_OK      : Boolean;
      R_Major   : Major_Type;
      R_Arg     : U64;
   begin
      Encode_Head (Buf, Write_Pos, Major, Arg, W_OK);
      pragma Assert (W_OK);
      pragma Assert (Write_Pos = Off + Encoded_Head_Len (Arg));
      pragma Assert (Canonical_Head_At (Buf, Off, Major, Arg));

      Decode_Head (Buf, Read_Pos, Write_Pos, R_Major, R_Arg, R_OK);
      pragma Assert (R_OK);
      Lemma_Head_Unique (Buf, Off, Major, R_Major, Arg, R_Arg);
      pragma Assert (R_Major = Major and then R_Arg = Arg and then Read_Pos = Write_Pos);
   end Lemma_Head_Roundtrip;

   procedure Lemma_Uint_Roundtrip
     (Buf : in out Bytes;
      Off : in     Index;
      Val : in     U64)
   is
      Write_Pos : Index := Off;
      Read_Pos  : Index := Off;
      W_OK      : Boolean;
      R_OK      : Boolean;
      R_Val     : U64;
   begin
      Encode_Uint (Buf, Write_Pos, Val, W_OK);
      pragma Assert (W_OK);
      Decode_Uint (Buf, Read_Pos, Write_Pos, R_Val, R_OK);
      pragma Assert (R_OK);
      Lemma_Head_Unique (Buf, Off, MT_Unsigned, MT_Unsigned, Val, R_Val);
      pragma Assert (R_Val = Val and then Read_Pos = Write_Pos);
   end Lemma_Uint_Roundtrip;

   procedure Lemma_Negint_Roundtrip
     (Buf : in out Bytes;
      Off : in     Index;
      N   : in     U64)
   is
      Write_Pos : Index := Off;
      Read_Pos  : Index := Off;
      W_OK      : Boolean;
      R_OK      : Boolean;
      R_N       : U64;
   begin
      Encode_Negint (Buf, Write_Pos, N, W_OK);
      pragma Assert (W_OK);
      Decode_Negint (Buf, Read_Pos, Write_Pos, R_N, R_OK);
      pragma Assert (R_OK);
      Lemma_Head_Unique (Buf, Off, MT_Negative, MT_Negative, N, R_N);
      pragma Assert (R_N = N and then Read_Pos = Write_Pos);
   end Lemma_Negint_Roundtrip;

   procedure Lemma_Bool_Roundtrip
     (Buf : in out Bytes;
      Off : in     Index;
      Val : in     Boolean)
   is
      Write_Pos : Index := Off;
      Read_Pos  : Index := Off;
      W_OK      : Boolean;
      R_OK      : Boolean;
      R_Val     : Boolean;
   begin
      Encode_Bool (Buf, Write_Pos, Val, W_OK);
      pragma Assert (W_OK);
      Decode_Bool (Buf, Read_Pos, Write_Pos, R_Val, R_OK);
      pragma Assert (R_OK);
      pragma Assert (R_Val = Val and then Read_Pos = Write_Pos);
   end Lemma_Bool_Roundtrip;

   procedure Lemma_Index_U64_Roundtrip (X : Index)
   with
     Ghost,
     Post => U64 (X) <= U64 (Index'Last) and then Index (U64 (X)) = X;

   procedure Lemma_Index_U64_Roundtrip (X : Index) is
      pragma Unreferenced (X);
   begin
      null;
   end Lemma_Index_U64_Roundtrip;

   procedure Lemma_U64_Eq_Index (A, B : Index)
   with
     Ghost,
     Pre  => U64 (A) = U64 (B),
     Post => A = B;

   procedure Lemma_U64_Eq_Index (A, B : Index) is
      UA : constant U64 := U64 (A);
      UB : constant U64 := U64 (B);
   begin
      Lemma_Index_U64_Roundtrip (A);
      Lemma_Index_U64_Roundtrip (B);
      pragma Assert (UA = UB);
      pragma Assert (Index (UA) = Index (UB));
      pragma Assert (A = Index (UA));
      pragma Assert (B = Index (UB));
   end Lemma_U64_Eq_Index;

   procedure Lemma_Bytes_Roundtrip
     (Buf  : in out Bytes;
      Off  : in     Index;
      Data : in     Bytes)
   is
      Len       : constant Index := Index (Data'Length);
      Len64     : constant U64 := U64 (Len);
      Write_Pos : Index := Off;
      Read_Pos  : Index := Off;
      W_OK      : Boolean;
      R_OK      : Boolean;
      R_Off     : Index;
      R_Len     : Index;
   begin
      Lemma_Index_U64_Roundtrip (Len);
      Encode_Bytes (Buf, Write_Pos, Data, W_OK);
      pragma Assert (W_OK);
      pragma Assert (Canonical_Head_At (Buf, Off, MT_Bytes, Len64));
      pragma Assert (Head_Well_Formed (Buf, Off, Write_Pos));
      pragma Assert (Interfaces.Shift_Right (Buf (Off), 5) = Byte (MT_Bytes));
      if Len64 <= 23 then
         pragma Assert ((Buf (Off) and 16#1F#) = Byte (Len64));
         pragma Assert (Head_Arg (Buf, Off, Write_Pos) = Len64);
      elsif Len64 <= 16#FF# then
         pragma Assert ((Buf (Off) and 16#1F#) = 24);
         pragma Assert (Head_Arg (Buf, Off, Write_Pos) = Len64);
      elsif Len64 <= 16#FFFF# then
         pragma Assert ((Buf (Off) and 16#1F#) = 25);
         pragma Assert (Head_Arg (Buf, Off, Write_Pos) = Len64);
      else
         pragma Assert ((Buf (Off) and 16#1F#) = 26);
         pragma Assert (Head_Arg (Buf, Off, Write_Pos) = Len64);
      end if;
      pragma Assert (Head_Arg (Buf, Off, Write_Pos) = Len64);
      pragma Assert (Index (Head_Arg (Buf, Off, Write_Pos)) = Len);

      Decode_Bytes (Buf, Read_Pos, Write_Pos, R_Off, R_Len, R_OK);
      pragma Assert (R_OK);
      Lemma_Head_Unique (Buf, Off, MT_Bytes, MT_Bytes, Len64, U64 (R_Len));
      Lemma_U64_Eq_Index (R_Len, Len);
      pragma Assert (R_Len = Len and then Read_Pos = Write_Pos);
      pragma Assert (R_Off = Off + Encoded_Head_Len (Len64));
      pragma Assert
        (for all K in Index range 0 .. Len - 1 =>
           Buf (R_Off + K) = Data (Data'First + K));
   end Lemma_Bytes_Roundtrip;

end FIDO2.CBOR;
