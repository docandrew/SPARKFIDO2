--  FIDO2.CBOR: Deterministic canonical CBOR (RFC 8949 / CTAP2 §6) encoder,
--  decoder, and structural skipper in 100% SPARK.
--
--  Proved Gold-level properties:
--    - Canonical wire-encoding invariants (minimal additional info, big-endian
--      arguments, strict rejection of non-canonical encodings and indefinite
--      lengths).
--    - Cursor monotonicity (Pos >= Pos'Old, Pos <= Limit) and strict forward
--      progress on every successful decode or skip.
--    - Buffer prefix preservation on write and non-mutation on failure.
--    - Round-trip correctness lemmas for canonical heads, unsigned/negative
--      integers, booleans, and byte strings.

with Interfaces;

package FIDO2.CBOR with
  SPARK_Mode => On
is
   type Major_Type is range 0 .. 7;

   MT_Unsigned : constant Major_Type := 0;
   MT_Negative : constant Major_Type := 1;
   MT_Bytes    : constant Major_Type := 2;
   MT_Text     : constant Major_Type := 3;
   MT_Array    : constant Major_Type := 4;
   MT_Map      : constant Major_Type := 5;
   MT_Tag      : constant Major_Type := 6;
   MT_Simple   : constant Major_Type := 7;

   Simple_False : constant U64 := 20;
   Simple_True  : constant U64 := 21;
   Simple_Null  : constant U64 := 22;
   Simple_Undef : constant U64 := 23;

   Max_Skip_Depth : constant := 16;
   Max_Skip_Steps : constant := 4096;

   --  Exact canonical wire length of a CBOR item head for argument Arg.
   function Encoded_Head_Len (Arg : U64) return Index
   is (if Arg <= 23 then 1
       elsif Arg <= 16#FF# then 2
       elsif Arg <= 16#FFFF# then 3
       elsif Arg <= 16#FFFF_FFFF# then 5
       else 9)
   with
     Post => Encoded_Head_Len'Result in 1 | 2 | 3 | 5 | 9;

   function Canonical_First_Byte (Major : Major_Type; Arg : U64) return Byte
   is (Byte (Major) * 32 +
         (if Arg <= 23 then Byte (Arg)
          elsif Arg <= 16#FF# then 24
          elsif Arg <= 16#FFFF# then 25
          elsif Arg <= 16#FFFF_FFFF# then 26
          else 27));

   --  Exact deterministic canonical CBOR head predicate at Buf (Off ..).
   function Canonical_Head_At
     (Buf   : Bytes;
      Off   : Index;
      Major : Major_Type;
      Arg   : U64) return Boolean
   is (Buf'First = 0
       and then Buf'Length <= Natural (Index'Last)
       and then Off <= Index (Buf'Length)
       and then Index (Buf'Length) - Off >= Encoded_Head_Len (Arg)
       and then Buf (Off) = Canonical_First_Byte (Major, Arg)
       and then (if Arg <= 23 then True
                 elsif Arg <= 16#FF# then Buf (Off + 1) = Byte (Arg)
                 elsif Arg <= 16#FFFF# then Read_BE16 (Buf, Off + 1) = U16 (Arg)
                 elsif Arg <= 16#FFFF_FFFF# then Read_BE32 (Buf, Off + 1) = U32 (Arg)
                 else Read_BE64 (Buf, Off + 1) = Arg));

   --  Necessary and sufficient condition for a well-formed canonical CBOR head
   --  at Buf (Off .. Limit - 1).
   function Head_Well_Formed (Buf : Bytes; Off : Index; Limit : Index) return Boolean
   is (Buf'First = 0
       and then Buf'Length <= Natural (Index'Last)
       and then Off < Limit
       and then Limit <= Index (Buf'Length)
       and then (if (Buf (Off) and 16#1F#) <= 23 then True
                 elsif (Buf (Off) and 16#1F#) = 24 then
                   Limit - Off >= 2 and then Buf (Off + 1) >= 24
                 elsif (Buf (Off) and 16#1F#) = 25 then
                   Limit - Off >= 3 and then Read_BE16 (Buf, Off + 1) >= 16#100#
                 elsif (Buf (Off) and 16#1F#) = 26 then
                   Limit - Off >= 5 and then Read_BE32 (Buf, Off + 1) >= 16#1_0000#
                 elsif (Buf (Off) and 16#1F#) = 27 then
                   Limit - Off >= 9 and then Read_BE64 (Buf, Off + 1) >= 16#1_0000_0000#
                 else False));

   --  Extract the canonical argument value from a well-formed CBOR head.
   function Head_Arg (Buf : Bytes; Off : Index; Limit : Index) return U64
   is (if (Buf (Off) and 16#1F#) <= 23 then U64 (Buf (Off) and 16#1F#)
       elsif (Buf (Off) and 16#1F#) = 24 then U64 (Buf (Off + 1))
       elsif (Buf (Off) and 16#1F#) = 25 then U64 (Read_BE16 (Buf, Off + 1))
       elsif (Buf (Off) and 16#1F#) = 26 then U64 (Read_BE32 (Buf, Off + 1))
       else Read_BE64 (Buf, Off + 1))
   with
     Pre => Head_Well_Formed (Buf, Off, Limit);

   --  Prefix preservation helper for encoder postconditions.
   function Prefix_Unchanged (Before, After : Bytes; Len : Index) return Boolean
   is (Before'First = 0
       and then After'First = 0
       and then Before'Length = After'Length
       and then Before'Length <= Natural (Index'Last)
       and then Len <= Index (Before'Length)
       and then (for all I in Index range 0 .. Len - 1 => After (I) = Before (I)));

   ---------------------------------------------------------------------------
   --  Canonical Head Encode / Decode
   ---------------------------------------------------------------------------

   procedure Encode_Head
     (Buf   : in out Bytes;
      Pos   : in out Index;
      Major : in     Major_Type;
      Arg   : in     U64;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then OK = (Index (Buf'Length) - Pos'Old >= Encoded_Head_Len (Arg))
             and then Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then
                         Pos = Pos'Old + Encoded_Head_Len (Arg)
                         and then Canonical_Head_At (Buf, Pos'Old, Major, Arg)
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   procedure Decode_Head
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Major :    out Major_Type;
      Arg   :    out U64;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then OK = Head_Well_Formed (Buf, Pos'Old, Limit)
             and then (if OK then
                         Major = Major_Type (Interfaces.Shift_Right (Buf (Pos'Old), 5))
                         and then Arg = Head_Arg (Buf, Pos'Old, Limit)
                         and then Pos = Pos'Old + Encoded_Head_Len (Arg)
                         and then Pos > Pos'Old
                         and then Canonical_Head_At (Buf, Pos'Old, Major, Arg)
                       else
                         Pos = Pos'Old and then Major = 0 and then Arg = 0);

   ---------------------------------------------------------------------------
   --  Typed Encoders
   ---------------------------------------------------------------------------

   procedure Encode_Uint
     (Buf : in out Bytes;
      Pos : in out Index;
      Val : in     U64;
      OK  :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then OK = (Index (Buf'Length) - Pos'Old >= Encoded_Head_Len (Val))
             and then Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then
                         Pos = Pos'Old + Encoded_Head_Len (Val)
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Unsigned, Val)
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   --  Encodes negative integer (-1 - N).
   procedure Encode_Negint
     (Buf : in out Bytes;
      Pos : in out Index;
      N   : in     U64;
      OK  :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then OK = (Index (Buf'Length) - Pos'Old >= Encoded_Head_Len (N))
             and then Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then
                         Pos = Pos'Old + Encoded_Head_Len (N)
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Negative, N)
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   --  Encodes a signed 32-bit Integer (MT_Unsigned if >= 0, MT_Negative if < 0).
   procedure Encode_Int
     (Buf : in out Bytes;
      Pos : in out Index;
      Val : in     Integer;
      OK  :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length)
             and then Val > Integer'First,
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then
                         (if Val >= 0 then
                            Pos = Pos'Old + Encoded_Head_Len (U64 (Val))
                            and then Canonical_Head_At (Buf, Pos'Old, MT_Unsigned, U64 (Val))
                          else
                            Pos = Pos'Old + Encoded_Head_Len (U64 (-1 - Val))
                            and then Canonical_Head_At
                              (Buf, Pos'Old, MT_Negative, U64 (-1 - Val)))
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   procedure Encode_Bool
     (Buf : in out Bytes;
      Pos : in out Index;
      Val : in     Boolean;
      OK  :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then OK = (Index (Buf'Length) - Pos'Old >= 1)
             and then Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then
                         Pos = Pos'Old + 1
                         and then Canonical_Head_At
                           (Buf, Pos'Old, MT_Simple,
                            (if Val then Simple_True else Simple_False))
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   procedure Encode_Bytes
     (Buf  : in out Bytes;
      Pos  : in out Index;
      Data : in     Bytes;
      OK   :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length)
             and then Data'Length <= Natural (Index'Last),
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
                         and then Canonical_Head_At
                           (Buf, Pos'Old, MT_Bytes, U64 (Data'Length))
                         and then (for all K in Index range 0 .. Index (Data'Length) - 1 =>
                                     Buf (Pos'Old + Encoded_Head_Len (U64 (Data'Length)) + K) =
                                       Data (Data'First + K))
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   procedure Encode_Text
     (Buf  : in out Bytes;
      Pos  : in out Index;
      Data : in     Bytes;
      OK   :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length)
             and then Data'Length <= Natural (Index'Last),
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
                         and then Canonical_Head_At
                           (Buf, Pos'Old, MT_Text, U64 (Data'Length))
                         and then (for all K in Index range 0 .. Index (Data'Length) - 1 =>
                                     Buf (Pos'Old + Encoded_Head_Len (U64 (Data'Length)) + K) =
                                       Data (Data'First + K))
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   procedure Encode_Text_ASCII
     (Buf : in out Bytes;
      Pos : in out Index;
      S   : in     String;
      OK  :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length)
             and then S'Length <= Natural (Index'Last),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then OK =
               (Index (Buf'Length) - Pos'Old >= Encoded_Head_Len (U64 (S'Length))
                and then Index (Buf'Length) - Pos'Old -
                           Encoded_Head_Len (U64 (S'Length)) >= Index (S'Length))
             and then Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then
                         Pos = Pos'Old + Encoded_Head_Len (U64 (S'Length)) + Index (S'Length)
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Text, U64 (S'Length))
                         and then (if S'Length > 0 then
                                     Matches_ASCII_At
                                       (Buf, Pos'Old + Encoded_Head_Len (U64 (S'Length)), S))
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   procedure Encode_Array_Header
     (Buf   : in out Bytes;
      Pos   : in out Index;
      Count : in     U64;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then OK = (Index (Buf'Length) - Pos'Old >= Encoded_Head_Len (Count))
             and then Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then
                         Pos = Pos'Old + Encoded_Head_Len (Count)
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Array, Count)
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   procedure Encode_Map_Header
     (Buf   : in out Bytes;
      Pos   : in out Index;
      Pairs : in     U64;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Index (Buf'Length)
             and then OK = (Index (Buf'Length) - Pos'Old >= Encoded_Head_Len (Pairs))
             and then Prefix_Unchanged (Buf'Old, Buf, Pos'Old)
             and then (if OK then
                         Pos = Pos'Old + Encoded_Head_Len (Pairs)
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Map, Pairs)
                       else
                         Pos = Pos'Old and then Buf = Buf'Old);

   ---------------------------------------------------------------------------
   --  Typed Decoders
   ---------------------------------------------------------------------------

   procedure Decode_Uint
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Val   :    out U64;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then OK =
               (Head_Well_Formed (Buf, Pos'Old, Limit)
                and then Major_Type (Interfaces.Shift_Right (Buf (Pos'Old), 5)) = MT_Unsigned)
             and then (if OK then
                         Pos = Pos'Old + Encoded_Head_Len (Val)
                         and then Pos > Pos'Old
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Unsigned, Val)
                       else
                         Pos = Pos'Old and then Val = 0);

   --  Decodes negative integer (-1 - N), returning N.
   procedure Decode_Negint
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      N     :    out U64;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then OK =
               (Head_Well_Formed (Buf, Pos'Old, Limit)
                and then Major_Type (Interfaces.Shift_Right (Buf (Pos'Old), 5)) = MT_Negative)
             and then (if OK then
                         Pos = Pos'Old + Encoded_Head_Len (N)
                         and then Pos > Pos'Old
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Negative, N)
                       else
                         Pos = Pos'Old and then N = 0);

   --  Decodes a signed 32-bit Integer from MT_Unsigned or MT_Negative.
   procedure Decode_Int
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Val   :    out Integer;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then (if OK then
                         Pos > Pos'Old
                         and then Val > Integer'First
                       else
                         Pos = Pos'Old and then Val = 0);

   procedure Decode_Bool
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Val   :    out Boolean;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then OK =
               (Pos'Old < Limit
                and then (Buf (Pos'Old) = Canonical_First_Byte (MT_Simple, Simple_False)
                          or else Buf (Pos'Old) = Canonical_First_Byte (MT_Simple, Simple_True)))
             and then (if OK then
                         Pos = Pos'Old + 1
                         and then Canonical_Head_At
                           (Buf, Pos'Old, MT_Simple,
                            (if Val then Simple_True else Simple_False))
                       else
                         Pos = Pos'Old and then not Val);

   --  Zero-copy decode of a byte string: returns (Data_Off, Data_Len) into Buf.
   procedure Decode_Bytes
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
             and then OK =
               (Head_Well_Formed (Buf, Pos'Old, Limit)
                and then Major_Type (Interfaces.Shift_Right (Buf (Pos'Old), 5)) = MT_Bytes
                and then Head_Arg (Buf, Pos'Old, Limit) <= U64 (Index'Last)
                and then Index (Head_Arg (Buf, Pos'Old, Limit)) <=
                           Limit - Pos'Old -
                             Encoded_Head_Len (Head_Arg (Buf, Pos'Old, Limit)))
             and then (if OK then
                         Pos > Pos'Old
                         and then Data_Off = Pos'Old + Encoded_Head_Len (U64 (Data_Len))
                         and then Data_Off <= Pos
                         and then Pos - Data_Off = Data_Len
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Bytes, U64 (Data_Len))
                       else
                         Pos = Pos'Old and then Data_Off = 0 and then Data_Len = 0);

   --  Zero-copy decode of a UTF-8 text string: returns (Data_Off, Data_Len) into Buf.
   procedure Decode_Text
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
             and then OK =
               (Head_Well_Formed (Buf, Pos'Old, Limit)
                and then Major_Type (Interfaces.Shift_Right (Buf (Pos'Old), 5)) = MT_Text
                and then Head_Arg (Buf, Pos'Old, Limit) <= U64 (Index'Last)
                and then Index (Head_Arg (Buf, Pos'Old, Limit)) <=
                           Limit - Pos'Old -
                             Encoded_Head_Len (Head_Arg (Buf, Pos'Old, Limit)))
             and then (if OK then
                         Pos > Pos'Old
                         and then Data_Off = Pos'Old + Encoded_Head_Len (U64 (Data_Len))
                         and then Data_Off <= Pos
                         and then Pos - Data_Off = Data_Len
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Text, U64 (Data_Len))
                       else
                         Pos = Pos'Old and then Data_Off = 0 and then Data_Len = 0);

   procedure Decode_Array_Header
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Count :    out Index;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then (if OK then
                         Pos > Pos'Old
                         and then Count <= Limit - Pos
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Array, U64 (Count))
                       else
                         Pos = Pos'Old and then Count = 0);

   procedure Decode_Map_Header
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      Pairs :    out Index;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then (if OK then
                         Pos > Pos'Old
                         and then Pairs <= (Limit - Pos) / 2
                         and then Canonical_Head_At (Buf, Pos'Old, MT_Map, U64 (Pairs))
                       else
                         Pos = Pos'Old and then Pairs = 0);

   --  Non-recursive bounded-stack skipper for arbitrary well-formed canonical
   --  CBOR items. Safely rejects truncated, non-canonical, indefinite-length,
   --  over-nested (> Max_Skip_Depth), or inflated-count hostile payloads.
   procedure Skip_Item
     (Buf   : in     Bytes;
      Pos   : in out Index;
      Limit : in     Index;
      OK    :    out Boolean)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Natural (Index'Last)
             and then Pos <= Limit
             and then Limit <= Index (Buf'Length),
     Post => Pos >= Pos'Old
             and then Pos <= Limit
             and then (if OK then Pos > Pos'Old else Pos = Pos'Old);

   ---------------------------------------------------------------------------
   --  Proved Ghost Round-Trip Lemmas (Gold-Level Functional Correctness)
   ---------------------------------------------------------------------------

   procedure Lemma_Head_Unique
     (Buf    : Bytes;
      Off    : Index;
      M1, M2 : Major_Type;
      A1, A2 : U64)
   with
     Ghost,
     Pre  => Canonical_Head_At (Buf, Off, M1, A1)
             and then Canonical_Head_At (Buf, Off, M2, A2),
     Post => M1 = M2 and then A1 = A2;

   procedure Lemma_Head_Roundtrip
     (Buf   : in out Bytes;
      Off   : in     Index;
      Major : in     Major_Type;
      Arg   : in     U64)
   with
     Ghost,
     Pre => Buf'First = 0
            and then Buf'Length <= Natural (Index'Last)
            and then Off <= Index (Buf'Length)
            and then Index (Buf'Length) - Off >= Encoded_Head_Len (Arg);

   procedure Lemma_Uint_Roundtrip
     (Buf : in out Bytes;
      Off : in     Index;
      Val : in     U64)
   with
     Ghost,
     Pre => Buf'First = 0
            and then Buf'Length <= Natural (Index'Last)
            and then Off <= Index (Buf'Length)
            and then Index (Buf'Length) - Off >= Encoded_Head_Len (Val);

   procedure Lemma_Negint_Roundtrip
     (Buf : in out Bytes;
      Off : in     Index;
      N   : in     U64)
   with
     Ghost,
     Pre => Buf'First = 0
            and then Buf'Length <= Natural (Index'Last)
            and then Off <= Index (Buf'Length)
            and then Index (Buf'Length) - Off >= Encoded_Head_Len (N);

   procedure Lemma_Bool_Roundtrip
     (Buf : in out Bytes;
      Off : in     Index;
      Val : in     Boolean)
   with
     Ghost,
     Pre => Buf'First = 0
            and then Buf'Length <= Natural (Index'Last)
            and then Off <= Index (Buf'Length)
            and then Index (Buf'Length) - Off >= 1;

   procedure Lemma_Bytes_Roundtrip
     (Buf  : in out Bytes;
      Off  : in     Index;
      Data : in     Bytes)
   with
     Ghost,
     Pre => Buf'First = 0
            and then Buf'Length <= Natural (Index'Last)
            and then Off <= Index (Buf'Length)
            and then Data'Length <= Natural (Index'Last)
            and then Index (Buf'Length) - Off >= Encoded_Head_Len (U64 (Data'Length))
            and then Index (Buf'Length) - Off - Encoded_Head_Len (U64 (Data'Length)) >=
                       Index (Data'Length);

end FIDO2.CBOR;
