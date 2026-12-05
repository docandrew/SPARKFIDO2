with Ada.Text_IO;
with FIDO2;
with FIDO2.CBOR;

procedure Test_CBOR is
   use FIDO2;
   use FIDO2.CBOR;
   use type Byte;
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

   procedure Test_Uint_Boundaries is
      type Val_Array is array (Positive range <>) of U64;
      Vals : constant Val_Array :=
        (0, 1, 23, 24, 100, 255, 256, 65535, 65536,
         16#FFFF_FFFF#, 16#1_0000_0000#, U64'Last);
      Buf  : Bytes (0 .. 31) := (others => 0);
      Pos  : Index;
      RPos : Index;
      Val  : U64;
      OK   : Boolean;
   begin
      for V of Vals loop
         Pos := 0;
         Encode_Uint (Buf, Pos, V, OK);
         Check (OK and then Pos = Encoded_Head_Len (V), "encode uint");

         RPos := 0;
         Decode_Uint (Buf, RPos, Pos, Val, OK);
         Check (OK and then RPos = Pos and then Val = V, "decode uint roundtrip");
      end loop;
   end Test_Uint_Boundaries;

   procedure Test_Signed_And_Negint is
      Buf  : Bytes (0 .. 31) := (others => 0);
      Pos  : Index := 0;
      RPos : Index := 0;
      IVal : Integer;
      NVal : U64;
      OK   : Boolean;
   begin
      --  COSE algorithms: -7 (ES256 -> 0x26), -8 (EdDSA -> 0x27), -25 (ECDH -> 0x38 0x18)
      Encode_Int (Buf, Pos, -7, OK);
      Check (OK and then Pos = 1 and then Buf (0) = 16#26#, "encode -7");
      Encode_Int (Buf, Pos, -8, OK);
      Check (OK and then Pos = 2 and then Buf (1) = 16#27#, "encode -8");
      Encode_Int (Buf, Pos, -25, OK);
      Check (OK and then Pos = 4 and then Buf (2) = 16#38# and then Buf (3) = 16#18#, "encode -25");
      Encode_Int (Buf, Pos, 0, OK);
      Check (OK and then Pos = 5 and then Buf (4) = 16#00#, "encode 0");
      Encode_Negint (Buf, Pos, 65536, OK);
      Check (OK and then Pos = 10, "encode negint 65536");

      Decode_Int (Buf, RPos, Pos, IVal, OK);
      Check (OK and then IVal = -7, "decode -7");
      Decode_Int (Buf, RPos, Pos, IVal, OK);
      Check (OK and then IVal = -8, "decode -8");
      Decode_Int (Buf, RPos, Pos, IVal, OK);
      Check (OK and then IVal = -25, "decode -25");
      Decode_Int (Buf, RPos, Pos, IVal, OK);
      Check (OK and then IVal = 0, "decode 0");
      Decode_Negint (Buf, RPos, Pos, NVal, OK);
      Check (OK and then NVal = 65536 and then RPos = Pos, "decode negint 65536");
   end Test_Signed_And_Negint;

   procedure Test_Strings_And_Bools is
      Buf  : Bytes (0 .. 511) := (others => 0);
      Data : Bytes (0 .. 299);
      Pos  : Index := 0;
      RPos : Index := 0;
      Off  : Index;
      Len  : Index;
      BVal : Boolean;
      OK   : Boolean;
   begin
      for I in Data'Range loop
         Data (I) := Byte (I mod 251);
      end loop;

      Encode_Bool (Buf, Pos, False, OK);
      Check (OK and then Buf (0) = 16#F4#, "encode false");
      Encode_Bool (Buf, Pos, True, OK);
      Check (OK and then Buf (1) = 16#F5#, "encode true");
      Encode_Text_ASCII (Buf, Pos, "ssh:", OK);
      Check (OK, "encode text ssh:");
      Encode_Bytes (Buf, Pos, Data, OK);
      Check (OK, "encode 300B bytes");

      Decode_Bool (Buf, RPos, Pos, BVal, OK);
      Check (OK and then not BVal, "decode false");
      Decode_Bool (Buf, RPos, Pos, BVal, OK);
      Check (OK and then BVal, "decode true");
      Decode_Text (Buf, RPos, Pos, Off, Len, OK);
      Check (OK and then Len = 4 and then Matches_ASCII_At (Buf, Off, "ssh:"), "decode text ssh:");
      Decode_Bytes (Buf, RPos, Pos, Off, Len, OK);
      Check (OK and then Len = 300 and then Buf (Off .. Off + 299) = Data and then RPos = Pos,
             "decode 300B bytes");
   end Test_Strings_And_Bools;

   procedure Test_Adversarial_Payloads is
      Pos   : Index;
      Major : Major_Type;
      Arg   : U64;
      Off   : Index;
      Len   : Index;
      BVal  : Boolean;
      Cnt   : Index;
      OK    : Boolean;
   begin
      --  1. Non-canonical integer encodings MUST be rejected.
      declare
         Bad1 : constant Bytes (0 .. 1) := (16#18#, 16#17#);  --  23 encoded with AI 24
         Bad2 : constant Bytes (0 .. 2) := (16#19#, 16#00#, 16#FF#);  --  255 with AI 25
         Bad3 : constant Bytes (0 .. 4) := (16#1A#, 16#00#, 16#00#, 16#FF#, 16#FF#);
         Bad4 : constant Bytes (0 .. 8) :=
           (16#1B#, 0, 0, 0, 0, 16#FF#, 16#FF#, 16#FF#, 16#FF#);
      begin
         Pos := 0;
         Decode_Head (Bad1, Pos, 2, Major, Arg, OK);
         Check (not OK and then Pos = 0, "reject non-canonical AI 24");
         Pos := 0;
         Decode_Head (Bad2, Pos, 3, Major, Arg, OK);
         Check (not OK and then Pos = 0, "reject non-canonical AI 25");
         Pos := 0;
         Decode_Head (Bad3, Pos, 5, Major, Arg, OK);
         Check (not OK and then Pos = 0, "reject non-canonical AI 26");
         Pos := 0;
         Decode_Head (Bad4, Pos, 9, Major, Arg, OK);
         Check (not OK and then Pos = 0, "reject non-canonical AI 27");
      end;

      --  2. Truncated heads and indefinite lengths MUST be rejected.
      declare
         Trunc1 : constant Bytes (0 .. 0) := (0 => 16#18#);
         Trunc2 : constant Bytes (0 .. 1) := (16#19#, 16#01#);
         Trunc3 : constant Bytes (0 .. 3) := (16#1A#, 16#00#, 16#01#, 16#00#);
         Indef1 : constant Bytes (0 .. 1) := (16#5F#, 16#FF#);  --  indefinite bstr
         Indef2 : constant Bytes (0 .. 1) := (16#BF#, 16#FF#);  --  indefinite map
         Resv   : constant Bytes (0 .. 0) := (0 => 16#1C#);     --  reserved AI 28
      begin
         Pos := 0; Decode_Head (Trunc1, Pos, 1, Major, Arg, OK);
         Check (not OK, "reject truncated AI 24");
         Pos := 0; Decode_Head (Trunc2, Pos, 2, Major, Arg, OK);
         Check (not OK, "reject truncated AI 25");
         Pos := 0; Decode_Head (Trunc3, Pos, 4, Major, Arg, OK);
         Check (not OK, "reject truncated AI 26");
         Pos := 0; Decode_Head (Indef1, Pos, 2, Major, Arg, OK);
         Check (not OK, "reject indefinite bstr");
         Pos := 0; Decode_Head (Indef2, Pos, 2, Major, Arg, OK);
         Check (not OK, "reject indefinite map");
         Pos := 0; Decode_Head (Resv, Pos, 1, Major, Arg, OK);
         Check (not OK, "reject reserved AI 28");
      end;

      --  3. Inflated-length hostile bombs MUST be rejected immediately.
      declare
         Bomb_Bytes : constant Bytes (0 .. 5) :=
           (16#5A#, 16#7F#, 16#FF#, 16#FF#, 16#FF#, 16#00#);
         Bomb_Map   : constant Bytes (0 .. 5) :=
           (16#BA#, 16#00#, 16#10#, 16#00#, 16#00#, 16#00#);
         Bomb_Arr   : constant Bytes (0 .. 2) := (16#85#, 16#01#, 16#02#);
      begin
         Pos := 0; Decode_Bytes (Bomb_Bytes, Pos, 6, Off, Len, OK);
         Check (not OK and then Pos = 0, "reject inflated byte string bomb");
         Pos := 0; Decode_Map_Header (Bomb_Map, Pos, 6, Cnt, OK);
         Check (not OK and then Pos = 0, "reject inflated map bomb");
         Pos := 0; Decode_Array_Header (Bomb_Arr, Pos, 3, Cnt, OK);
         Check (not OK and then Pos = 0, "reject inflated array bomb");
         Pos := 0; Skip_Item (Bomb_Map, Pos, 6, OK);
         Check (not OK and then Pos = 0, "skipper rejects map bomb");
      end;

      --  4. Over-nested arrays (> Max_Skip_Depth = 16) MUST be rejected.
      declare
         Deep : Bytes (0 .. 20) := (others => 16#81#);  --  array(1) repeated
      begin
         Deep (20) := 16#00#;
         Pos := 0;
         Skip_Item (Deep, Pos, 21, OK);
         Check (not OK and then Pos = 0, "skipper rejects over-nested array");
      end;

      --  5. Non-boolean simple values rejected by Decode_Bool.
      declare
         Null_Val  : constant Bytes (0 .. 0) := (0 => 16#F6#);
         Float_Val : constant Bytes (0 .. 2) := (16#F9#, 16#3C#, 16#00#);
      begin
         Pos := 0; Decode_Bool (Null_Val, Pos, 1, BVal, OK);
         Check (not OK, "reject null as bool");
         Pos := 0; Skip_Item (Float_Val, Pos, 3, OK);
         Check (not OK, "skipper rejects float16");
      end;

      --  6. Valid complex nested CBOR structure skipped cleanly.
      declare
         Nested : Bytes (0 .. 127) := (others => 0);
         WPos   : Index := 0;
      begin
         Encode_Map_Header (Nested, WPos, 2, OK);
         Check (OK, "nested map hdr");
         Encode_Uint (Nested, WPos, 1, OK);
         Encode_Array_Header (Nested, WPos, 2, OK);
         Encode_Text_ASCII (Nested, WPos, "alpha", OK);
         Encode_Bool (Nested, WPos, True, OK);
         Encode_Uint (Nested, WPos, 2, OK);
         Encode_Map_Header (Nested, WPos, 1, OK);
         Encode_Text_ASCII (Nested, WPos, "k", OK);
         Encode_Int (Nested, WPos, -8, OK);
         Check (OK, "nested map build");

         Pos := 0;
         Skip_Item (Nested, Pos, WPos, OK);
         Check (OK and then Pos = WPos, "skipper consumes exact nested map");
      end;

      --  7. Buffer-too-small leaves buffer and Pos strictly unchanged.
      declare
         Tiny     : Bytes (0 .. 2) := (16#AA#, 16#BB#, 16#CC#);
         Expected : constant Bytes (0 .. 2) := Tiny;
         Payload  : constant Bytes (0 .. 3) := (1, 2, 3, 4);
      begin
         Pos := 0;
         Encode_Bytes (Tiny, Pos, Payload, OK);
         Check (not OK and then Pos = 0 and then Tiny = Expected, "buffer-too-small non-mutation");
      end;
   end Test_Adversarial_Payloads;

begin
   Test_Uint_Boundaries;
   Test_Signed_And_Negint;
   Test_Strings_And_Bools;
   Test_Adversarial_Payloads;
   Ada.Text_IO.Put_Line ("test_cbor: ALL" & Natural'Image (Passed) & " checks PASSED");
end Test_CBOR;
