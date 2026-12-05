with Ada.Numerics.Big_Numbers.Big_Integers;
with Test_Crypto;

package body Test_P256 is
   use Ada.Numerics.Big_Numbers.Big_Integers;

   --  NIST FIPS 186-5 P-256 curve parameters:
   --    p  = 2^256 - 2^224 + 2^192 + 2^96 - 1
   --    a  = p - 3
   --    b  = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
   --    n  = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
   --    Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
   --    Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

   P_Mod : constant Big_Integer :=
     From_String ("115792089210356248762697446949407573530086143415290314195533631308867097853951");
   A_Cur : constant Big_Integer := P_Mod - 3;
   B_Cur : constant Big_Integer :=
     From_String ("41058363725152142129326129780047268409114441015993725554835256314039467401291");
   N_Ord : constant Big_Integer :=
     From_String ("115792089210356248762697446949407573529996955224135760342422259061068512044369");
   Gx    : constant Big_Integer :=
     From_String ("48439561293906451759052585252797914202762949526041747995844080717082404635286");
   Gy    : constant Big_Integer :=
     From_String ("36134250956749795798585127919587881956611106672985015071877198253568414405109");

   type Point is record
      X, Y : Big_Integer;
      Inf  : Boolean := True;
   end record;

   function Bytes_To_Big (B : Bytes_32) return Big_Integer is
      Acc : Big_Integer := 0;
   begin
      for I in Index range 0 .. 31 loop
         Acc := Acc * 256 + To_Big_Integer (Integer (B (I)));
      end loop;
      return Acc;
   end Bytes_To_Big;

   procedure Big_To_Bytes (V : Big_Integer; B : out Bytes_32) is
      Cur : Big_Integer := V;
      Rem_V : Big_Integer;
   begin
      B := (others => 0);
      for I in reverse Index range 0 .. 31 loop
         Rem_V := Cur mod 256;
         B (I) := Byte (To_Integer (Rem_V));
         Cur := Cur / 256;
      end loop;
   end Big_To_Bytes;

   function Mod_Inv (A, M : Big_Integer) return Big_Integer is
      --  Extended Euclidean algorithm for modular inverse mod prime M.
      T     : Big_Integer := 0;
      New_T : Big_Integer := 1;
      R     : Big_Integer := M;
      New_R : Big_Integer := A mod M;
      Q, Tmp : Big_Integer;
   begin
      while New_R /= 0 loop
         Q := R / New_R;
         Tmp := T - Q * New_T; T := New_T; New_T := Tmp;
         Tmp := R - Q * New_R; R := New_R; New_R := Tmp;
      end loop;
      return T mod M;
   end Mod_Inv;

   function On_Curve (Pt : Point) return Boolean is
   begin
      if Pt.Inf then
         return False;
      end if;
      declare
         LHS : constant Big_Integer := (Pt.Y * Pt.Y) mod P_Mod;
         RHS : constant Big_Integer :=
           ((Pt.X * Pt.X mod P_Mod) * Pt.X + A_Cur * Pt.X + B_Cur) mod P_Mod;
      begin
         return LHS = RHS;
      end;
   end On_Curve;

   function Point_Add (P1, P2 : Point) return Point is
      Lam, X3, Y3 : Big_Integer;
   begin
      if P1.Inf then
         return P2;
      elsif P2.Inf then
         return P1;
      end if;

      if P1.X = P2.X then
         if (P1.Y + P2.Y) mod P_Mod = 0 then
            return (X => 0, Y => 0, Inf => True);
         end if;
         --  Point doubling
         Lam := ((3 * P1.X * P1.X + A_Cur) mod P_Mod) * Mod_Inv ((2 * P1.Y) mod P_Mod, P_Mod) mod P_Mod;
      else
         Lam := ((P2.Y - P1.Y) mod P_Mod) * Mod_Inv ((P2.X - P1.X) mod P_Mod, P_Mod) mod P_Mod;
      end if;

      X3 := (Lam * Lam - P1.X - P2.X) mod P_Mod;
      Y3 := (Lam * (P1.X - X3) - P1.Y) mod P_Mod;
      return (X => X3, Y => Y3, Inf => False);
   end Point_Add;

   function Scalar_Mul (K : Big_Integer; Base : Point) return Point is
      Res : Point := (X => 0, Y => 0, Inf => True);
      Add : Point := Base;
      Cur : Big_Integer := K;
   begin
      while Cur > 0 loop
         if (Cur mod 2) = 1 then
            Res := Point_Add (Res, Add);
         end if;
         Add := Point_Add (Add, Add);
         Cur := Cur / 2;
      end loop;
      return Res;
   end Scalar_Mul;

   procedure Keygen
     (Priv  : out Bytes_32;
      Pub_X : out Bytes_32;
      Pub_Y : out Bytes_32;
      OK    : out Boolean)
   is
      R_Bytes : Bytes_32;
      D       : Big_Integer;
      G       : constant Point := (X => Gx, Y => Gy, Inf => False);
      Q       : Point;
      Step    : Boolean;
   begin
      Priv := (others => 0);
      Pub_X := (others => 0);
      Pub_Y := (others => 0);
      OK := False;

      Test_Crypto.Random_Bytes (R_Bytes, Step);
      if not Step then
         return;
      end if;
      D := (Bytes_To_Big (R_Bytes) mod (N_Ord - 1)) + 1;
      Q := Scalar_Mul (D, G);
      if Q.Inf or else not On_Curve (Q) then
         return;
      end if;

      Big_To_Bytes (D, Priv);
      Big_To_Bytes (Q.X, Pub_X);
      Big_To_Bytes (Q.Y, Pub_Y);
      OK := True;
   end Keygen;

   procedure ECDH
     (Priv     : in  Bytes_32;
      Peer_X   : in  Bytes_32;
      Peer_Y   : in  Bytes_32;
      Shared_X : out Bytes_32;
      OK       : out Boolean)
   is
      D    : constant Big_Integer := Bytes_To_Big (Priv);
      Peer : constant Point := (X => Bytes_To_Big (Peer_X), Y => Bytes_To_Big (Peer_Y), Inf => False);
      Res  : Point;
   begin
      Shared_X := (others => 0);
      OK := False;

      if D <= 0 or else D >= N_Ord or else not On_Curve (Peer) then
         return;
      end if;

      Res := Scalar_Mul (D, Peer);
      if Res.Inf then
         return;
      end if;

      Big_To_Bytes (Res.X, Shared_X);
      OK := True;
   end ECDH;

   procedure Self_Test is
      --  RFC 5903 §8.1 NIST P-256 ECDH test vector (known private keys i, r -> exact shared Zx)
      Di : constant Bytes_32 :=
        (16#C8#, 16#8F#, 16#01#, 16#F5#, 16#10#, 16#D9#, 16#AC#, 16#3F#,
         16#70#, 16#A2#, 16#92#, 16#DA#, 16#A2#, 16#31#, 16#6D#, 16#E5#,
         16#44#, 16#E9#, 16#AA#, 16#B8#, 16#AF#, 16#E8#, 16#40#, 16#49#,
         16#C6#, 16#2A#, 16#9C#, 16#57#, 16#86#, 16#2D#, 16#14#, 16#33#);
      Qr_X : constant Bytes_32 :=
        (16#D1#, 16#2D#, 16#FB#, 16#52#, 16#89#, 16#C8#, 16#D4#, 16#F8#,
         16#12#, 16#08#, 16#B7#, 16#02#, 16#70#, 16#39#, 16#8C#, 16#34#,
         16#22#, 16#96#, 16#97#, 16#0A#, 16#0B#, 16#CC#, 16#B7#, 16#4C#,
         16#73#, 16#6F#, 16#C7#, 16#55#, 16#44#, 16#94#, 16#BF#, 16#63#);
      Qr_Y : constant Bytes_32 :=
        (16#56#, 16#FB#, 16#F3#, 16#CA#, 16#36#, 16#6C#, 16#C2#, 16#3E#,
         16#81#, 16#57#, 16#85#, 16#4C#, 16#13#, 16#C5#, 16#8D#, 16#6A#,
         16#AC#, 16#23#, 16#F0#, 16#46#, 16#AD#, 16#A3#, 16#0F#, 16#83#,
         16#53#, 16#E7#, 16#4F#, 16#33#, 16#03#, 16#98#, 16#72#, 16#AB#);
      Exp_Z : constant Bytes_32 :=
        (16#D6#, 16#84#, 16#0F#, 16#6B#, 16#42#, 16#F6#, 16#ED#, 16#AF#,
         16#D1#, 16#31#, 16#16#, 16#E0#, 16#E1#, 16#25#, 16#65#, 16#20#,
         16#2F#, 16#EF#, 16#8E#, 16#9E#, 16#CE#, 16#7D#, 16#CE#, 16#03#,
         16#81#, 16#24#, 16#64#, 16#D0#, 16#4B#, 16#94#, 16#42#, 16#DE#);
      Got_Z : Bytes_32;
      OK    : Boolean;
   begin
      ECDH (Di, Qr_X, Qr_Y, Got_Z, OK);
      pragma Assert (OK and then Got_Z = Exp_Z);
   end Self_Test;

end Test_P256;
