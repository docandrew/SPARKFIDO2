with Interfaces;

package body Test_Crypto is
   use type Interfaces.Unsigned_8;
   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_64;

   ---------------------------------------------------------------------------
   --  SHA-256 (FIPS 180-4)
   ---------------------------------------------------------------------------

   type U32_Arr_64 is array (0 .. 63) of U32;

   K256 : constant U32_Arr_64 :=
     (16#428A2F98#, 16#71374491#, 16#B5C0FBCF#, 16#E9B5DBA5#,
      16#3956C25B#, 16#59F111F1#, 16#923F82A4#, 16#AB1C5ED5#,
      16#D807AA98#, 16#12835B01#, 16#243185BE#, 16#550C7DC3#,
      16#72BE5D74#, 16#80DEB1FE#, 16#9BDC06A7#, 16#C19BF174#,
      16#E49B69C1#, 16#EFBE4786#, 16#0FC19DC6#, 16#240CA1CC#,
      16#2DE92C6F#, 16#4A7484AA#, 16#5CB0A9DC#, 16#76F988DA#,
      16#983E5152#, 16#A831C66D#, 16#B00327C8#, 16#BF597FC7#,
      16#C6E00BF3#, 16#D5A79147#, 16#06CA6351#, 16#14292967#,
      16#27B70A85#, 16#2E1B2138#, 16#4D2C6DFC#, 16#53380D13#,
      16#650A7354#, 16#766A0ABB#, 16#81C2C92E#, 16#92722C85#,
      16#A2BFE8A1#, 16#A81A664B#, 16#C24B8B70#, 16#C76C51A3#,
      16#D192E819#, 16#D6990624#, 16#F40E3585#, 16#106AA070#,
      16#19A4C116#, 16#1E376C08#, 16#2748774C#, 16#34B0BCB5#,
      16#391C0CB3#, 16#4ED8AA4A#, 16#5B9CCA4F#, 16#682E6FF3#,
      16#748F82EE#, 16#78A5636F#, 16#84C87814#, 16#8CC70208#,
      16#90BEFFFA#, 16#A4506CEB#, 16#BEF9A3F7#, 16#C67178F2#);

   type U32_Arr_8 is array (0 .. 7) of U32;

   procedure SHA256_Compress (H : in out U32_Arr_8; Block : Bytes_64) is
      W : U32_Arr_64 := (others => 0);
      A, B, C, D, E, F, G, Hv : U32;
      S0, S1, Ch, Maj, T1, T2 : U32;
   begin
      for I in 0 .. 15 loop
         W (I) := Read_BE32 (Block, Index (I * 4));
      end loop;
      for I in 16 .. 63 loop
         S0 := Interfaces.Rotate_Right (W (I - 15), 7)
               xor Interfaces.Rotate_Right (W (I - 15), 18)
               xor Interfaces.Shift_Right (W (I - 15), 3);
         S1 := Interfaces.Rotate_Right (W (I - 2), 17)
               xor Interfaces.Rotate_Right (W (I - 2), 19)
               xor Interfaces.Shift_Right (W (I - 2), 10);
         W (I) := W (I - 16) + S0 + W (I - 7) + S1;
      end loop;

      A := H (0); B := H (1); C := H (2); D := H (3);
      E := H (4); F := H (5); G := H (6); Hv := H (7);

      for I in 0 .. 63 loop
         S1  := Interfaces.Rotate_Right (E, 6)
                xor Interfaces.Rotate_Right (E, 11)
                xor Interfaces.Rotate_Right (E, 25);
         Ch  := (E and F) xor ((not E) and G);
         T1  := Hv + S1 + Ch + K256 (I) + W (I);
         S0  := Interfaces.Rotate_Right (A, 2)
                xor Interfaces.Rotate_Right (A, 13)
                xor Interfaces.Rotate_Right (A, 22);
         Maj := (A and B) xor (A and C) xor (B and C);
         T2  := S0 + Maj;

         Hv := G; G := F; F := E; E := D + T1;
         D := C; C := B; B := A; A := T1 + T2;
      end loop;

      H (0) := H (0) + A; H (1) := H (1) + B;
      H (2) := H (2) + C; H (3) := H (3) + D;
      H (4) := H (4) + E; H (5) := H (5) + F;
      H (6) := H (6) + G; H (7) := H (7) + Hv;
   end SHA256_Compress;

   procedure SHA256
     (Data   : in  Bytes;
      Digest : out Bytes_32;
      OK     : out Boolean)
   is
      H      : U32_Arr_8 :=
        (16#6A09E667#, 16#BB67AE85#, 16#3C6EF372#, 16#A54FF53A#,
         16#510E527F#, 16#9B05688C#, 16#1F83D9AB#, 16#5BE0CD19#);
      Block  : Bytes_64 := (others => 0);
      Len    : constant Index := Index (Data'Length);
      Pos    : Index := 0;
      Rem_Ln : Index;
      Bits   : constant U64 := U64 (Len) * 8;
   begin
      while Len - Pos >= 64 loop
         for K in Index range 0 .. 63 loop
            Block (K) := Data (Data'First + Pos + K);
         end loop;
         SHA256_Compress (H, Block);
         Pos := Pos + 64;
      end loop;

      Block := (others => 0);
      Rem_Ln := Len - Pos;
      if Rem_Ln > 0 then
         for K in Index range 0 .. Rem_Ln - 1 loop
            Block (K) := Data (Data'First + Pos + K);
         end loop;
      end if;
      Block (Rem_Ln) := 16#80#;

      if Rem_Ln >= 56 then
         SHA256_Compress (H, Block);
         Block := (others => 0);
      end if;

      Write_BE64 (Block, 56, Bits);
      SHA256_Compress (H, Block);

      Digest := (others => 0);
      for I in 0 .. 7 loop
         Write_BE32 (Digest, Index (I * 4), H (I));
      end loop;
      OK := True;
   end SHA256;

   ---------------------------------------------------------------------------
   --  HMAC-SHA-256 (FIPS 198-1) & HKDF-SHA-256 (RFC 5869)
   ---------------------------------------------------------------------------

   procedure HMAC_SHA256
     (Key  : in  Bytes;
      Data : in  Bytes;
      Tag  : out Bytes_32;
      OK   : out Boolean)
   is
      K_Block : Bytes_64 := (others => 0);
      I_Pad   : Bytes (0 .. 63 + Index (Data'Length)) := (others => 0);
      O_Pad   : Bytes (0 .. 95) := (others => 0);
      Inner   : Bytes_32;
      Step    : Boolean;
   begin
      if Key'Length > 64 then
         SHA256 (Key, K_Block (0 .. 31), Step);
         if not Step then
            Tag := (others => 0);
            OK := False;
            return;
         end if;
      elsif Key'Length > 0 then
         for I in Index range 0 .. Index (Key'Length) - 1 loop
            K_Block (I) := Key (Key'First + I);
         end loop;
      end if;

      for I in Index range 0 .. 63 loop
         I_Pad (I) := K_Block (I) xor 16#36#;
         O_Pad (I) := K_Block (I) xor 16#5C#;
      end loop;
      if Data'Length > 0 then
         for I in Index range 0 .. Index (Data'Length) - 1 loop
            I_Pad (64 + I) := Data (Data'First + I);
         end loop;
      end if;

      SHA256 (I_Pad, Inner, Step);
      if not Step then
         Tag := (others => 0);
         OK := False;
         return;
      end if;

      O_Pad (64 .. 95) := Inner;
      SHA256 (O_Pad, Tag, OK);
   end HMAC_SHA256;

   procedure HKDF_SHA256
     (Salt    : in  Bytes;
      IKM     : in  Bytes;
      Info    : in  Bytes;
      Out_Key : out Bytes_32;
      OK      : out Boolean)
   is
      PRK  : Bytes_32;
      Msg  : Bytes (0 .. Index (Info'Length)) := (others => 0);
      Step : Boolean;
   begin
      HMAC_SHA256 (Salt, IKM, PRK, Step);
      if not Step then
         Out_Key := (others => 0);
         OK := False;
         return;
      end if;

      if Info'Length > 0 then
         for I in Index range 0 .. Index (Info'Length) - 1 loop
            Msg (I) := Info (Info'First + I);
         end loop;
      end if;
      Msg (Index (Info'Length)) := 16#01#;
      HMAC_SHA256 (PRK, Msg, Out_Key, OK);
   end HKDF_SHA256;

   ---------------------------------------------------------------------------
   --  AES-256-CBC (FIPS 197 + NIST SP 800-38A)
   ---------------------------------------------------------------------------

   type Byte_Arr_256 is array (Byte) of Byte;

   SBox : constant Byte_Arr_256 :=
     (16#63#, 16#7C#, 16#77#, 16#7B#, 16#F2#, 16#6B#, 16#6F#, 16#C5#,
      16#30#, 16#01#, 16#67#, 16#2B#, 16#FE#, 16#D7#, 16#AB#, 16#76#,
      16#CA#, 16#82#, 16#C9#, 16#7D#, 16#FA#, 16#59#, 16#47#, 16#F0#,
      16#AD#, 16#D4#, 16#A2#, 16#AF#, 16#9C#, 16#A4#, 16#72#, 16#C0#,
      16#B7#, 16#FD#, 16#93#, 16#26#, 16#36#, 16#3F#, 16#F7#, 16#CC#,
      16#34#, 16#A5#, 16#E5#, 16#F1#, 16#71#, 16#D8#, 16#31#, 16#15#,
      16#04#, 16#C7#, 16#23#, 16#C3#, 16#18#, 16#96#, 16#05#, 16#9A#,
      16#07#, 16#12#, 16#80#, 16#E2#, 16#EB#, 16#27#, 16#B2#, 16#75#,
      16#09#, 16#83#, 16#2C#, 16#1A#, 16#1B#, 16#6E#, 16#5A#, 16#A0#,
      16#52#, 16#3B#, 16#D6#, 16#B3#, 16#29#, 16#E3#, 16#2F#, 16#84#,
      16#53#, 16#D1#, 16#00#, 16#ED#, 16#20#, 16#FC#, 16#B1#, 16#5B#,
      16#6A#, 16#CB#, 16#BE#, 16#39#, 16#4A#, 16#4C#, 16#58#, 16#CF#,
      16#D0#, 16#EF#, 16#AA#, 16#FB#, 16#43#, 16#4D#, 16#33#, 16#85#,
      16#45#, 16#F9#, 16#02#, 16#7F#, 16#50#, 16#3C#, 16#9F#, 16#A8#,
      16#51#, 16#A3#, 16#40#, 16#8F#, 16#92#, 16#9D#, 16#38#, 16#F5#,
      16#BC#, 16#B6#, 16#DA#, 16#21#, 16#10#, 16#FF#, 16#F3#, 16#D2#,
      16#CD#, 16#0C#, 16#13#, 16#EC#, 16#5F#, 16#97#, 16#44#, 16#17#,
      16#C4#, 16#A7#, 16#7E#, 16#3D#, 16#64#, 16#5D#, 16#19#, 16#73#,
      16#60#, 16#81#, 16#4F#, 16#DC#, 16#22#, 16#2A#, 16#90#, 16#88#,
      16#46#, 16#EE#, 16#B8#, 16#14#, 16#DE#, 16#5E#, 16#0B#, 16#DB#,
      16#E0#, 16#32#, 16#3A#, 16#0A#, 16#49#, 16#06#, 16#24#, 16#5C#,
      16#C2#, 16#D3#, 16#AC#, 16#62#, 16#91#, 16#95#, 16#E4#, 16#79#,
      16#E7#, 16#C8#, 16#37#, 16#6D#, 16#8D#, 16#D5#, 16#4E#, 16#A9#,
      16#6C#, 16#56#, 16#F4#, 16#EA#, 16#65#, 16#7A#, 16#AE#, 16#08#,
      16#BA#, 16#78#, 16#25#, 16#2E#, 16#1C#, 16#A6#, 16#B4#, 16#C6#,
      16#E8#, 16#DD#, 16#74#, 16#1F#, 16#4B#, 16#BD#, 16#8B#, 16#8A#,
      16#70#, 16#3E#, 16#B5#, 16#66#, 16#48#, 16#03#, 16#F6#, 16#0E#,
      16#61#, 16#35#, 16#57#, 16#B9#, 16#86#, 16#C1#, 16#1D#, 16#9E#,
      16#E1#, 16#F8#, 16#98#, 16#11#, 16#69#, 16#D9#, 16#8E#, 16#94#,
      16#9B#, 16#1E#, 16#87#, 16#E9#, 16#CE#, 16#55#, 16#28#, 16#DF#,
      16#8C#, 16#A1#, 16#89#, 16#0D#, 16#BF#, 16#E6#, 16#42#, 16#68#,
      16#41#, 16#99#, 16#2D#, 16#0F#, 16#B0#, 16#54#, 16#BB#, 16#16#);

   Inv_SBox : constant Byte_Arr_256 :=
     (16#52#, 16#09#, 16#6A#, 16#D5#, 16#30#, 16#36#, 16#A5#, 16#38#,
      16#BF#, 16#40#, 16#A3#, 16#9E#, 16#81#, 16#F3#, 16#D7#, 16#FB#,
      16#7C#, 16#E3#, 16#39#, 16#82#, 16#9B#, 16#2F#, 16#FF#, 16#87#,
      16#34#, 16#8E#, 16#43#, 16#44#, 16#C4#, 16#DE#, 16#E9#, 16#CB#,
      16#54#, 16#7B#, 16#94#, 16#32#, 16#A6#, 16#C2#, 16#23#, 16#3D#,
      16#EE#, 16#4C#, 16#95#, 16#0B#, 16#42#, 16#FA#, 16#C3#, 16#4E#,
      16#08#, 16#2E#, 16#A1#, 16#66#, 16#28#, 16#D9#, 16#24#, 16#B2#,
      16#76#, 16#5B#, 16#A2#, 16#49#, 16#6D#, 16#8B#, 16#D1#, 16#25#,
      16#72#, 16#F8#, 16#F6#, 16#64#, 16#86#, 16#68#, 16#98#, 16#16#,
      16#D4#, 16#A4#, 16#5C#, 16#CC#, 16#5D#, 16#65#, 16#B6#, 16#92#,
      16#6C#, 16#70#, 16#48#, 16#50#, 16#FD#, 16#ED#, 16#B9#, 16#DA#,
      16#5E#, 16#15#, 16#46#, 16#57#, 16#A7#, 16#8D#, 16#9D#, 16#84#,
      16#90#, 16#D8#, 16#AB#, 16#00#, 16#8C#, 16#BC#, 16#D3#, 16#0A#,
      16#F7#, 16#E4#, 16#58#, 16#05#, 16#B8#, 16#B3#, 16#45#, 16#06#,
      16#D0#, 16#2C#, 16#1E#, 16#8F#, 16#CA#, 16#3F#, 16#0F#, 16#02#,
      16#C1#, 16#AF#, 16#BD#, 16#03#, 16#01#, 16#13#, 16#8A#, 16#6B#,
      16#3A#, 16#91#, 16#11#, 16#41#, 16#4F#, 16#67#, 16#DC#, 16#EA#,
      16#97#, 16#F2#, 16#CF#, 16#CE#, 16#F0#, 16#B4#, 16#E6#, 16#73#,
      16#96#, 16#AC#, 16#74#, 16#22#, 16#E7#, 16#AD#, 16#35#, 16#85#,
      16#E2#, 16#F9#, 16#37#, 16#E8#, 16#1C#, 16#75#, 16#DF#, 16#6E#,
      16#47#, 16#F1#, 16#1A#, 16#71#, 16#1D#, 16#29#, 16#C5#, 16#89#,
      16#6F#, 16#B7#, 16#62#, 16#0E#, 16#AA#, 16#18#, 16#BE#, 16#1B#,
      16#FC#, 16#56#, 16#3E#, 16#4B#, 16#C6#, 16#D2#, 16#79#, 16#20#,
      16#9A#, 16#DB#, 16#C0#, 16#FE#, 16#78#, 16#CD#, 16#5A#, 16#F4#,
      16#1F#, 16#DD#, 16#A8#, 16#33#, 16#88#, 16#07#, 16#C7#, 16#31#,
      16#B1#, 16#12#, 16#10#, 16#59#, 16#27#, 16#80#, 16#EC#, 16#5F#,
      16#60#, 16#51#, 16#7F#, 16#A9#, 16#19#, 16#B5#, 16#4A#, 16#0D#,
      16#2D#, 16#E5#, 16#7A#, 16#9F#, 16#93#, 16#C9#, 16#9C#, 16#EF#,
      16#A0#, 16#E0#, 16#3B#, 16#4D#, 16#AE#, 16#2A#, 16#F5#, 16#B0#,
      16#C8#, 16#EB#, 16#BB#, 16#3C#, 16#83#, 16#53#, 16#99#, 16#61#,
      16#17#, 16#2B#, 16#04#, 16#7E#, 16#BA#, 16#77#, 16#D6#, 16#26#,
      16#E1#, 16#69#, 16#14#, 16#63#, 16#55#, 16#21#, 16#0C#, 16#7D#);

   type AES256_RK is array (0 .. 14) of Bytes_16;

   function XTime (X : Byte) return Byte
   is (if (X and 16#80#) /= 0 then Interfaces.Shift_Left (X, 1) xor 16#1B#
       else Interfaces.Shift_Left (X, 1));

   function GF_Mul (A, B : Byte) return Byte is
      P  : Byte := 0;
      AA : Byte := A;
      BB : Byte := B;
   begin
      for Bit in 0 .. 7 loop
         if (BB and 1) /= 0 then
            P := P xor AA;
         end if;
         AA := XTime (AA);
         BB := Interfaces.Shift_Right (BB, 1);
      end loop;
      return P;
   end GF_Mul;

   procedure AES256_Expand (Key : Bytes_32; RK : out AES256_RK) is
      W    : Bytes (0 .. 239) := (others => 0);
      Rcon : constant array (1 .. 7) of Byte :=
        (16#01#, 16#02#, 16#04#, 16#08#, 16#10#, 16#20#, 16#40#);
      T    : Bytes (0 .. 3);
      I    : Index := 32;
   begin
      W (0 .. 31) := Key;
      while I < 240 loop
         T := W (I - 4 .. I - 1);
         if (I mod 32) = 0 then
            T := (SBox (T (1)) xor Rcon (Positive (I / 32)),
                  SBox (T (2)),
                  SBox (T (3)),
                  SBox (T (0)));
         elsif (I mod 32) = 16 then
            T := (SBox (T (0)), SBox (T (1)), SBox (T (2)), SBox (T (3)));
         end if;
         for J in Index range 0 .. 3 loop
            W (I + J) := W (I - 32 + J) xor T (J);
         end loop;
         I := I + 4;
      end loop;

      for R in 0 .. 14 loop
         RK (R) := W (Index (R * 16) .. Index (R * 16 + 15));
      end loop;
   end AES256_Expand;

   procedure Add_Round_Key (S : in out Bytes_16; K : Bytes_16) is
   begin
      for I in Index range 0 .. 15 loop
         S (I) := S (I) xor K (I);
      end loop;
   end Add_Round_Key;

   procedure AES256_Encrypt_Block (RK : AES256_RK; In_B : Bytes_16; Out_B : out Bytes_16) is
      S : Bytes_16 := In_B;
      T : Bytes_16;
   begin
      Add_Round_Key (S, RK (0));
      for R in 1 .. 14 loop
         for I in Index range 0 .. 15 loop
            S (I) := SBox (S (I));
         end loop;
         --  ShiftRows
         T := S;
         S (1)  := T (5);  S (5)  := T (9);  S (9)  := T (13); S (13) := T (1);
         S (2)  := T (10); S (6)  := T (14); S (10) := T (2);  S (14) := T (6);
         S (3)  := T (15); S (7)  := T (3);  S (11) := T (7);  S (15) := T (11);

         if R < 14 then
            --  MixColumns
            for C in 0 .. 3 loop
               declare
                  B0 : constant Index := Index (C * 4);
                  A0 : constant Byte := S (B0);
                  A1 : constant Byte := S (B0 + 1);
                  A2 : constant Byte := S (B0 + 2);
                  A3 : constant Byte := S (B0 + 3);
               begin
                  S (B0)     := GF_Mul (A0, 2) xor GF_Mul (A1, 3) xor A2 xor A3;
                  S (B0 + 1) := A0 xor GF_Mul (A1, 2) xor GF_Mul (A2, 3) xor A3;
                  S (B0 + 2) := A0 xor A1 xor GF_Mul (A2, 2) xor GF_Mul (A3, 3);
                  S (B0 + 3) := GF_Mul (A0, 3) xor A1 xor A2 xor GF_Mul (A3, 2);
               end;
            end loop;
         end if;
         Add_Round_Key (S, RK (R));
      end loop;
      Out_B := S;
   end AES256_Encrypt_Block;

   procedure AES256_Decrypt_Block (RK : AES256_RK; In_B : Bytes_16; Out_B : out Bytes_16) is
      S : Bytes_16 := In_B;
      T : Bytes_16;
   begin
      Add_Round_Key (S, RK (14));
      for R in reverse 0 .. 13 loop
         --  InvShiftRows
         T := S;
         S (1)  := T (13); S (5)  := T (1);  S (9)  := T (5);  S (13) := T (9);
         S (2)  := T (10); S (6)  := T (14); S (10) := T (2);  S (14) := T (6);
         S (3)  := T (7);  S (7)  := T (11); S (11) := T (15); S (15) := T (3);
         for I in Index range 0 .. 15 loop
            S (I) := Inv_SBox (S (I));
         end loop;
         Add_Round_Key (S, RK (R));
         if R > 0 then
            --  InvMixColumns
            for C in 0 .. 3 loop
               declare
                  B0 : constant Index := Index (C * 4);
                  A0 : constant Byte := S (B0);
                  A1 : constant Byte := S (B0 + 1);
                  A2 : constant Byte := S (B0 + 2);
                  A3 : constant Byte := S (B0 + 3);
               begin
                  S (B0)     := GF_Mul (A0, 14) xor GF_Mul (A1, 11) xor GF_Mul (A2, 13) xor GF_Mul (A3, 9);
                  S (B0 + 1) := GF_Mul (A0, 9)  xor GF_Mul (A1, 14) xor GF_Mul (A2, 11) xor GF_Mul (A3, 13);
                  S (B0 + 2) := GF_Mul (A0, 13) xor GF_Mul (A1, 9)  xor GF_Mul (A2, 14) xor GF_Mul (A3, 11);
                  S (B0 + 3) := GF_Mul (A0, 11) xor GF_Mul (A1, 13) xor GF_Mul (A2, 9)  xor GF_Mul (A3, 14);
               end;
            end loop;
         end if;
      end loop;
      Out_B := S;
   end AES256_Decrypt_Block;

   procedure AES_256_CBC_Encrypt
     (Key        : in  Bytes_32;
      IV         : in  Bytes_16;
      Plaintext  : in  Bytes;
      Ciphertext : out Bytes;
      OK         : out Boolean)
   is
      RK   : AES256_RK;
      Prev : Bytes_16 := IV;
      Blk  : Bytes_16;
      OutB : Bytes_16;
      Len  : constant Index := Index (Plaintext'Length);
      Pos  : Index := 0;
   begin
      Ciphertext := (others => 0);
      if Len = 0 or else (Len mod 16) /= 0 or else Ciphertext'Length /= Plaintext'Length then
         OK := False;
         return;
      end if;

      AES256_Expand (Key, RK);
      while Pos < Len loop
         for K in Index range 0 .. 15 loop
            Blk (K) := Plaintext (Plaintext'First + Pos + K) xor Prev (K);
         end loop;
         AES256_Encrypt_Block (RK, Blk, OutB);
         for K in Index range 0 .. 15 loop
            Ciphertext (Ciphertext'First + Pos + K) := OutB (K);
         end loop;
         Prev := OutB;
         Pos := Pos + 16;
      end loop;
      OK := True;
   end AES_256_CBC_Encrypt;

   procedure AES_256_CBC_Decrypt
     (Key        : in  Bytes_32;
      IV         : in  Bytes_16;
      Ciphertext : in  Bytes;
      Plaintext  : out Bytes;
      OK         : out Boolean)
   is
      RK   : AES256_RK;
      Prev : Bytes_16 := IV;
      Blk  : Bytes_16;
      DecB : Bytes_16;
      Len  : constant Index := Index (Ciphertext'Length);
      Pos  : Index := 0;
   begin
      Plaintext := (others => 0);
      if Len = 0 or else (Len mod 16) /= 0 or else Plaintext'Length /= Ciphertext'Length then
         OK := False;
         return;
      end if;

      AES256_Expand (Key, RK);
      while Pos < Len loop
         for K in Index range 0 .. 15 loop
            Blk (K) := Ciphertext (Ciphertext'First + Pos + K);
         end loop;
         AES256_Decrypt_Block (RK, Blk, DecB);
         for K in Index range 0 .. 15 loop
            Plaintext (Plaintext'First + Pos + K) := DecB (K) xor Prev (K);
         end loop;
         Prev := Blk;
         Pos := Pos + 16;
      end loop;
      OK := True;
   end AES_256_CBC_Decrypt;

   ---------------------------------------------------------------------------
   --  Deterministic Commutative Mock P-256 Keygen / ECDH & CSPRNG
   ---------------------------------------------------------------------------

   PRNG_Counter : U32 := 1;

   procedure Random_Bytes
     (Buf : out Bytes;
      OK  : out Boolean)
   is
      Seed   : Bytes (0 .. 7) := (others => 0);
      Digest : Bytes_32;
      Step   : Boolean;
      Pos    : Index := 0;
      Len    : constant Index := Index (Buf'Length);
   begin
      Buf := (others => 0);
      while Pos < Len loop
         Write_BE32 (Seed, 0, PRNG_Counter);
         Write_BE32 (Seed, 4, 16#F1D0_2026#);
         PRNG_Counter := PRNG_Counter + 1;
         SHA256 (Seed, Digest, Step);
         if not Step then
            OK := False;
            return;
         end if;
         for K in Index range 0 .. 31 loop
            exit when Pos >= Len;
            Buf (Buf'First + Pos) := Digest (K);
            Pos := Pos + 1;
         end loop;
      end loop;
      OK := True;
   end Random_Bytes;

   --  Mock P-256 public key: Pub_X = SHA256("pubx" || Priv), Pub_Y = SHA256("puby" || Priv).
   --  Mock ECDH: computes Pub_X(Priv), sorts (My_X, Peer_X) lexicographically,
   --  and returns SHA256("ecdh" || Low || High), which is strictly commutative
   --  between platform and mock authenticator!
   procedure Mock_Derive_Public
     (Priv  : in  Bytes_32;
      Pub_X : out Bytes_32;
      Pub_Y : out Bytes_32)
   is
      In_Buf : Bytes (0 .. 35);
      Step   : Boolean;
   begin
      Copy_ASCII ("pubx", In_Buf (0 .. 3));
      In_Buf (4 .. 35) := Priv;
      SHA256 (In_Buf, Pub_X, Step);
      pragma Assert (Step);
      Copy_ASCII ("puby", In_Buf (0 .. 3));
      SHA256 (In_Buf, Pub_Y, Step);
      pragma Assert (Step);
   end Mock_Derive_Public;

   procedure P256_Keygen
     (Priv  : out Bytes_32;
      Pub_X : out Bytes_32;
      Pub_Y : out Bytes_32;
      OK    : out Boolean)
   is
      Step : Boolean;
   begin
      Random_Bytes (Priv, Step);
      if not Step then
         Pub_X := (others => 0);
         Pub_Y := (others => 0);
         OK := False;
         return;
      end if;
      Mock_Derive_Public (Priv, Pub_X, Pub_Y);
      OK := True;
   end P256_Keygen;

   procedure P256_ECDH
     (Priv     : in  Bytes_32;
      Peer_X   : in  Bytes_32;
      Peer_Y   : in  Bytes_32;
      Shared_X : out Bytes_32;
      OK       : out Boolean)
   is
      pragma Unreferenced (Peer_Y);
      My_X, My_Y : Bytes_32;
      In_Buf     : Bytes (0 .. 67);
      My_Less    : Boolean := False;
   begin
      Mock_Derive_Public (Priv, My_X, My_Y);
      for I in Index range 0 .. 31 loop
         if My_X (I) < Peer_X (I) then
            My_Less := True;
            exit;
         elsif My_X (I) > Peer_X (I) then
            My_Less := False;
            exit;
         end if;
      end loop;

      Copy_ASCII ("ecdh", In_Buf (0 .. 3));
      if My_Less then
         In_Buf (4 .. 35) := My_X;
         In_Buf (36 .. 67) := Peer_X;
      else
         In_Buf (4 .. 35) := Peer_X;
         In_Buf (36 .. 67) := My_X;
      end if;
      SHA256 (In_Buf, Shared_X, OK);
   end P256_ECDH;

   function Make_Ops return CTAP2.Crypto_Ops is
   begin
      return
        (SHA256              => SHA256'Access,
         HMAC_SHA256         => HMAC_SHA256'Access,
         HKDF_SHA256         => HKDF_SHA256'Access,
         AES_256_CBC_Encrypt => AES_256_CBC_Encrypt'Access,
         AES_256_CBC_Decrypt => AES_256_CBC_Decrypt'Access,
         P256_Keygen         => P256_Keygen'Access,
         P256_ECDH           => P256_ECDH'Access,
         Random_Bytes        => Random_Bytes'Access);
   end Make_Ops;

   procedure Self_Test is
      --  NIST FIPS 180-4 SHA-256("abc")
      ABC : constant Bytes (0 .. 2) := (16#61#, 16#62#, 16#63#);
      Expected_SHA : constant Bytes_32 :=
        (16#BA#, 16#78#, 16#16#, 16#BF#, 16#8F#, 16#01#, 16#CF#, 16#EA#,
         16#41#, 16#41#, 16#40#, 16#DE#, 16#5D#, 16#AE#, 16#22#, 16#23#,
         16#B0#, 16#03#, 16#61#, 16#A3#, 16#96#, 16#17#, 16#7A#, 16#9C#,
         16#B4#, 16#10#, 16#FF#, 16#61#, 16#F2#, 16#00#, 16#15#, 16#AD#);
      --  FIPS 197 Appendix C.3 AES-256 test vector
      AES_Key : constant Bytes_32 :=
        (16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
         16#08#, 16#09#, 16#0A#, 16#0B#, 16#0C#, 16#0D#, 16#0E#, 16#0F#,
         16#10#, 16#11#, 16#12#, 16#13#, 16#14#, 16#15#, 16#16#, 16#17#,
         16#18#, 16#19#, 16#1A#, 16#1B#, 16#1C#, 16#1D#, 16#1E#, 16#1F#);
      AES_PT : constant Bytes_16 :=
        (16#00#, 16#11#, 16#22#, 16#33#, 16#44#, 16#55#, 16#66#, 16#77#,
         16#88#, 16#99#, 16#AA#, 16#BB#, 16#CC#, 16#DD#, 16#EE#, 16#FF#);
      Expected_CT : constant Bytes_16 :=
        (16#8E#, 16#A2#, 16#B7#, 16#CA#, 16#51#, 16#67#, 16#45#, 16#BF#,
         16#EA#, 16#FC#, 16#49#, 16#90#, 16#4B#, 16#49#, 16#60#, 16#89#);
      Zero_IV : constant Bytes_16 := (others => 0);
      Dig     : Bytes_32;
      CT, PT  : Bytes_16;
      OK      : Boolean;
   begin
      SHA256 (ABC, Dig, OK);
      pragma Assert (OK and then Dig = Expected_SHA);

      AES_256_CBC_Encrypt (AES_Key, Zero_IV, AES_PT, CT, OK);
      pragma Assert (OK and then CT = Expected_CT);

      AES_256_CBC_Decrypt (AES_Key, Zero_IV, CT, PT, OK);
      pragma Assert (OK and then PT = AES_PT);
   end Self_Test;

end Test_Crypto;
