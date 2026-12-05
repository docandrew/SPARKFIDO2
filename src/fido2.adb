package body FIDO2 with
  SPARK_Mode => On
is
   procedure Write_BE16 (Buf : in out Bytes; Off : Index; Val : U16) is
   begin
      Buf (Off)     := Byte (Interfaces.Shift_Right (Val, 8) and 16#FF#);
      Buf (Off + 1) := Byte (Val and 16#FF#);
   end Write_BE16;

   procedure Write_BE32 (Buf : in out Bytes; Off : Index; Val : U32) is
   begin
      Buf (Off)     := Byte (Interfaces.Shift_Right (Val, 24) and 16#FF#);
      Buf (Off + 1) := Byte (Interfaces.Shift_Right (Val, 16) and 16#FF#);
      Buf (Off + 2) := Byte (Interfaces.Shift_Right (Val, 8) and 16#FF#);
      Buf (Off + 3) := Byte (Val and 16#FF#);
   end Write_BE32;

   procedure Write_BE64 (Buf : in out Bytes; Off : Index; Val : U64) is
   begin
      Buf (Off)     := Byte (Interfaces.Shift_Right (Val, 56) and 16#FF#);
      Buf (Off + 1) := Byte (Interfaces.Shift_Right (Val, 48) and 16#FF#);
      Buf (Off + 2) := Byte (Interfaces.Shift_Right (Val, 40) and 16#FF#);
      Buf (Off + 3) := Byte (Interfaces.Shift_Right (Val, 32) and 16#FF#);
      Buf (Off + 4) := Byte (Interfaces.Shift_Right (Val, 24) and 16#FF#);
      Buf (Off + 5) := Byte (Interfaces.Shift_Right (Val, 16) and 16#FF#);
      Buf (Off + 6) := Byte (Interfaces.Shift_Right (Val, 8) and 16#FF#);
      Buf (Off + 7) := Byte (Val and 16#FF#);
   end Write_BE64;

   procedure Scrub (Buf : in out Bytes) is
   begin
      for I in Buf'Range loop
         Buf (I) := 0;
         pragma Loop_Invariant (for all J in Buf'First .. I => Buf (J) = 0);
      end loop;
      pragma Inspection_Point (Buf);
   end Scrub;

   function Constant_Time_Equal (A, B : Bytes) return Boolean is
      Diff : Byte := 0;
   begin
      if A'Length = 0 then
         return True;
      end if;
      for K in Index range 0 .. A'Length - 1 loop
         Diff := Diff or (A (A'First + K) xor B (B'First + K));
         pragma Loop_Invariant
           ((Diff = 0) =
              (for all J in Index range 0 .. K =>
                 A (A'First + J) = B (B'First + J)));
      end loop;
      return Diff = 0;
   end Constant_Time_Equal;

   function Bytes_Equal (A, B : Bytes) return Boolean is
   begin
      if A'Length /= B'Length then
         return False;
      end if;
      if A'Length = 0 then
         return True;
      end if;
      for K in Index range 0 .. A'Length - 1 loop
         if A (A'First + K) /= B (B'First + K) then
            return False;
         end if;
         pragma Loop_Invariant
           (for all J in Index range 0 .. K =>
              A (A'First + J) = B (B'First + J));
      end loop;
      return True;
   end Bytes_Equal;

   procedure Copy_ASCII_At (S : String; Buf : in out Bytes; Off : Index) is
      Len : constant Index := Index (S'Length);
   begin
      if Len = 0 then
         return;
      end if;
      for I in Index range Off .. Off + Len - 1 loop
         Buf (I) := Byte (Character'Pos (S (S'First + Natural (I - Off))));
         pragma Loop_Invariant
           (for all J in Index range Off .. I =>
              Buf (J) = Byte (Character'Pos (S (S'First + Natural (J - Off)))));
         pragma Loop_Invariant
           (for all J in Buf'Range =>
              (if J < Off or else J > I then
                 Buf (J) = Buf'Loop_Entry (J)));
      end loop;
   end Copy_ASCII_At;

   procedure Copy_ASCII (S : String; Buf : out Bytes) is
   begin
      Buf := (others => 0);
      if S'Length = 0 then
         return;
      end if;
      Copy_ASCII_At (S, Buf, Buf'First);
   end Copy_ASCII;

end FIDO2;
