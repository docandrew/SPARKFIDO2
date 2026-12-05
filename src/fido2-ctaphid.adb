package body FIDO2.CTAPHID with
  SPARK_Mode => On
is
   function Map_HID_Error (Code : Byte) return Status
   is (case Code is
          when ERR_INVALID_SEQ     => Invalid_Sequence,
          when ERR_MSG_TIMEOUT     => Timeout,
          when ERR_INVALID_CHANNEL => Invalid_Channel,
          when others              => Device_Error);

   procedure Build_Init_Packet
     (CID     : in  U32;
      Cmd     : in  Byte;
      Payload : in  Bytes;
      Pkt     : out HID_Report)
   is
      Len      : constant Index := Index (Payload'Length);
      Copy_Len : constant Index := Min_Index (Init_Data_Size, Len);
   begin
      Pkt := (others => 0);
      Write_BE32 (Pkt, 0, CID);
      Pkt (4) := Cmd;
      Write_BE16 (Pkt, 5, U16 (Len));
      if Copy_Len > 0 then
         Pkt (Init_Header_Size .. Init_Header_Size + Copy_Len - 1) :=
           Payload (0 .. Copy_Len - 1);
      end if;
   end Build_Init_Packet;

   procedure Build_Cont_Packet
     (CID     : in  U32;
      Seq     : in  Byte;
      Payload : in  Bytes;
      Offset  : in  Index;
      Pkt     : out HID_Report)
   is
      Rem_Len  : constant Index := Index (Payload'Length) - Offset;
      Copy_Len : constant Index := Min_Index (Cont_Data_Size, Rem_Len);
   begin
      Pkt := (others => 0);
      Write_BE32 (Pkt, 0, CID);
      Pkt (4) := Seq;
      if Copy_Len > 0 then
         Pkt (Cont_Header_Size .. Cont_Header_Size + Copy_Len - 1) :=
           Payload (Offset .. Offset + Copy_Len - 1);
      end if;
   end Build_Cont_Packet;

   procedure Init_Reassembler
     (State        : out Reassembly_State;
      CID          : in  U32;
      Expected_Cmd : in  Byte)
   is
   begin
      State :=
        (CID          => CID,
         Expected_Cmd => Expected_Cmd,
         Started      => False,
         Complete     => False,
         Expected_Len => 0,
         Received     => 0,
         Next_Seq     => 0);
   end Init_Reassembler;

   procedure Feed_Packet
     (State    : in out Reassembly_State;
      Buf      : in out Bytes;
      Pkt      : in     HID_Report;
      Outcome  :    out Feed_Outcome;
      KA_State :    out Keepalive_Status;
      Err_Code :    out Byte)
   is
      Pkt_CID : constant U32 := Read_BE32 (Pkt, 0);
      Tag     : constant Byte := Pkt (4);
   begin
      KA_State := Other;
      Err_Code := 0;

      if Pkt_CID /= State.CID then
         Outcome := Ignored_Wrong_CID;
         return;
      end if;

      --  KEEPALIVE is valid at any point while waiting for or receiving a
      --  response, and MUST NOT disturb in-progress reassembly state.
      if Tag = CMD_KEEPALIVE then
         KA_State := Decode_Keepalive (Pkt (7));
         Outcome := Keepalive_Received;
         return;
      end if;

      if Tag = CMD_ERROR then
         Err_Code := Pkt (7);
         Outcome := Device_Error;
         return;
      end if;

      if not State.Started then
         if Tag /= State.Expected_Cmd then
            Outcome := Protocol_Error;
            return;
         end if;

         declare
            Total_Len : constant Index := Index (Read_BE16 (Pkt, 5));
            Copy_Len  : Index;
         begin
            if Total_Len > Max_Payload then
               Outcome := Protocol_Error;
               return;
            end if;
            if Total_Len > Index (Buf'Length) then
               Outcome := Buffer_Too_Small;
               return;
            end if;

            Copy_Len := Min_Index (Init_Data_Size, Total_Len);
            if Copy_Len > 0 then
               Buf (0 .. Copy_Len - 1) :=
                 Pkt (Init_Header_Size .. Init_Header_Size + Copy_Len - 1);
            end if;

            State.Started      := True;
            State.Expected_Len := Total_Len;
            State.Received     := Copy_Len;
            State.Next_Seq     := 0;
            State.Complete     := (Copy_Len = Total_Len);

            if State.Complete then
               Outcome := Message_Complete;
            else
               Outcome := Need_More_Packets;
            end if;
         end;
      else
         --  Expecting continuation packet with bit 7 clear and SEQ = Next_Seq.
         if (Tag and 16#80#) /= 0 or else Tag /= State.Next_Seq then
            Outcome := Protocol_Error;
            return;
         end if;

         declare
            Rem_Len  : constant Index := State.Expected_Len - State.Received;
            Copy_Len : constant Index := Min_Index (Cont_Data_Size, Rem_Len);
            Start    : constant Index := State.Received;
         begin
            pragma Assert (Copy_Len > 0);
            Buf (Start .. Start + Copy_Len - 1) :=
              Pkt (Cont_Header_Size .. Cont_Header_Size + Copy_Len - 1);

            State.Received := Start + Copy_Len;
            State.Next_Seq := State.Next_Seq + 1;
            State.Complete := (State.Received = State.Expected_Len);

            if State.Complete then
               Outcome := Message_Complete;
            else
               Outcome := Need_More_Packets;
            end if;
         end;
      end if;
   end Feed_Packet;

   --  Send a complete CTAPHID request (INIT + 0..128 CONT packets) and scrub
   --  the transient 64-byte TX report buffer on every exit path.
   procedure Send_Message
     (Ch      : in  Channel;
      CID     : in  U32;
      Cmd     : in  Byte;
      Payload : in  Bytes;
      OK      : out Boolean)
   with
     Pre => Transport_Ready (Ch)
            and then (Cmd and 16#80#) /= 0
            and then Payload'First = 0
            and then Payload'Length <= Max_Payload;

   procedure Send_Message
     (Ch      : in  Channel;
      CID     : in  U32;
      Cmd     : in  Byte;
      Payload : in  Bytes;
      OK      : out Boolean)
   is
      Pkt    : HID_Report;
      Len    : constant Index := Index (Payload'Length);
      Offset : Index;
      X_OK   : Boolean;

      procedure Scrub_Pkt with
        Global => (Output => Pkt),
        Post   => (for all B of Pkt => B = 0);

      procedure Scrub_Pkt is
      begin
         pragma Warnings (GNATprove, Off, "unused assignment",
                          Reason => "scrub transient HID report; store kept by Inspection_Point");
         Pkt := (others => 0);
         pragma Warnings (GNATprove, On, "unused assignment");
         pragma Inspection_Point (Pkt);
      end Scrub_Pkt;
   begin
      OK := False;

      Build_Init_Packet (CID, Cmd, Payload, Pkt);
      Ch.Send_Report.all (Pkt, X_OK);
      if not X_OK then
         pragma Warnings (GNATprove, Off, "statement has no effect",
                          Reason => "scrubbing sensitive TX report on error exit");
         pragma Warnings (GNATprove, Off, "is set by * but not used after the call",
                          Reason => "scrubbing sensitive TX report on error exit");
         Scrub_Pkt;
         pragma Warnings (GNATprove, On, "is set by * but not used after the call");
         pragma Warnings (GNATprove, On, "statement has no effect");
         return;
      end if;

      Offset := Min_Index (Init_Data_Size, Len);
      for Seq in Byte range 0 .. 127 loop
         exit when Offset >= Len;
         pragma Loop_Invariant (Offset = Init_Data_Size + Index (Seq) * Cont_Data_Size);
         pragma Loop_Invariant (Offset < Len);

         Build_Cont_Packet (CID, Seq, Payload, Offset, Pkt);
         Ch.Send_Report.all (Pkt, X_OK);
         if not X_OK then
            pragma Warnings (GNATprove, Off, "statement has no effect",
                             Reason => "scrubbing sensitive TX report on error exit");
            pragma Warnings (GNATprove, Off, "is set by * but not used after the call",
                             Reason => "scrubbing sensitive TX report on error exit");
            Scrub_Pkt;
            pragma Warnings (GNATprove, On, "is set by * but not used after the call");
            pragma Warnings (GNATprove, On, "statement has no effect");
            return;
         end if;

         Offset := Offset + Min_Index (Cont_Data_Size, Len - Offset);
      end loop;

      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "scrubbing sensitive TX report before return");
      pragma Warnings (GNATprove, Off, "is set by * but not used after the call",
                       Reason => "scrubbing sensitive TX report before return");
      Scrub_Pkt;
      pragma Warnings (GNATprove, On, "is set by * but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      OK := True;
   end Send_Message;

   --  Generic CTAPHID command/response exchange on an allocated channel.
   procedure Exchange
     (Ch           : in  Channel;
      Cmd          : in  Byte;
      Request      : in  Bytes;
      Response     : out Bytes;
      Response_Len : out Index;
      Result       : out Status)
   with
     Pre  => Channel_Ready (Ch)
             and then (Cmd and 16#80#) /= 0
             and then Request'First = 0
             and then Request'Length <= Max_Payload
             and then Response'First = 0
             and then Response'Length in 1 .. Max_Payload,
     Post => Response_Len <= Index (Response'Length)
             and then (if Result /= Success then Response_Len = 0);

   procedure Exchange
     (Ch           : in  Channel;
      Cmd          : in  Byte;
      Request      : in  Bytes;
      Response     : out Bytes;
      Response_Len : out Index;
      Result       : out Status)
   is
      State     : Reassembly_State;
      Pkt       : HID_Report;
      X_OK      : Boolean;
      Outcome   : Feed_Outcome;
      KA_State  : Keepalive_Status;
      Err_Code  : Byte;
      KA_Count  : Natural := 0;
      Stale_Cnt : Natural := 0;
      Max_Loop  : constant Positive :=
        Ch.Max_Keepalives + Ch.Max_Stale_Packets + 130;
   begin
      Response := (others => 0);
      Response_Len := 0;
      Result := Transport_Failure;

      Send_Message (Ch, Ch.CID, Cmd, Request, X_OK);
      if not X_OK then
         return;
      end if;

      Init_Reassembler (State, Ch.CID, Cmd);

      for Step in 1 .. Max_Loop loop
         pragma Loop_Invariant (Valid_Reassembly (State, Index (Response'Length)));
         pragma Loop_Invariant (not State.Complete);
         pragma Loop_Invariant (Response_Len = 0);

         Ch.Recv_Report.all (Pkt, X_OK);
         if not X_OK then
            Result := Transport_Failure;
            return;
         end if;

         Feed_Packet (State, Response, Pkt, Outcome, KA_State, Err_Code);

         case Outcome is
            when Ignored_Wrong_CID =>
               if Stale_Cnt >= Ch.Max_Stale_Packets then
                  Result := Timeout;
                  return;
               end if;
               Stale_Cnt := Stale_Cnt + 1;

            when Keepalive_Received =>
               if Ch.On_Keepalive /= null then
                  Ch.On_Keepalive.all (KA_State);
               end if;
               if KA_Count >= Ch.Max_Keepalives then
                  Result := Keepalive_Limit_Exceeded;
                  return;
               end if;
               KA_Count := KA_Count + 1;

            when Need_More_Packets =>
               null;

            when Message_Complete =>
               Response_Len := State.Received;
               Result := Success;
               return;

            when Device_Error =>
               Result := Map_HID_Error (Err_Code);
               return;

            when Protocol_Error =>
               Result := Malformed_Response;
               return;

            when Buffer_Too_Small =>
               Result := Buffer_Too_Small;
               return;
         end case;
      end loop;

      Result := Timeout;
   end Exchange;

   procedure Init
     (Ch     : in out Channel;
      Nonce  : in     Bytes_8;
      Result :    out Status)
   is
      Pkt  : HID_Report;
      X_OK : Boolean;
   begin
      Result := Transport_Failure;
      Ch.Allocated := False;
      Ch.CID := 0;

      Send_Message (Ch, Broadcast_CID, CMD_INIT, Nonce, X_OK);
      if not X_OK then
         return;
      end if;

      --  Wait for CTAPHID_INIT response matching our 8-byte nonce.
      for Round in 1 .. Ch.Max_Stale_Packets loop
         Ch.Recv_Report.all (Pkt, X_OK);
         if not X_OK then
            Result := Transport_Failure;
            return;
         end if;

         declare
            Pkt_CID : constant U32 := Read_BE32 (Pkt, 0);
            Tag     : constant Byte := Pkt (4);
            Len     : constant U16 := Read_BE16 (Pkt, 5);
         begin
            if Pkt_CID /= Broadcast_CID then
               null;  --  stale traffic on another channel: discard
            elsif Tag = CMD_ERROR then
               Result := Map_HID_Error (Pkt (7));
               return;
            elsif Tag = CMD_INIT then
               if Len < 17 then
                  Result := Malformed_Response;
                  return;
               end if;
               if Constant_Time_Equal (Pkt (7 .. 14), Nonce) then
                  declare
                     New_CID : constant U32 := Read_BE32 (Pkt, 15);
                  begin
                     if New_CID = 0 or else New_CID = Broadcast_CID then
                        Result := Invalid_Channel;
                        return;
                     end if;
                     Ch.CID              := New_CID;
                     Ch.Protocol_Version := Pkt (19);
                     Ch.Device_Major     := Pkt (20);
                     Ch.Device_Minor     := Pkt (21);
                     Ch.Device_Build     := Pkt (22);
                     Ch.Capabilities     := Pkt (23);
                     Ch.Allocated        := True;
                     Result              := Success;
                     return;
                  end;
               end if;
               --  Non-matching nonce from another initiator's INIT: ignore.
            end if;
         end;
      end loop;

      Result := Timeout;
   end Init;

   procedure Ping
     (Ch       : in  Channel;
      Payload  : in  Bytes;
      Resp     : out Bytes;
      Resp_Len : out Index;
      Result   : out Status)
   is
   begin
      Exchange (Ch, CMD_PING, Payload, Resp, Resp_Len, Result);
   end Ping;

   procedure Wink
     (Ch     : in  Channel;
      Result : out Status)
   is
      Empty    : constant Bytes (0 .. -1) := (others => 0);
      Dummy    : Bytes (0 .. 63);
      Dummy_Ln : Index;
   begin
      Exchange (Ch, CMD_WINK, Empty, Dummy, Dummy_Ln, Result);
   end Wink;

   procedure Cancel
     (Ch     : in  Channel;
      Result : out Status)
   is
      Empty : constant Bytes (0 .. -1) := (others => 0);
      X_OK  : Boolean;
   begin
      Send_Message (Ch, Ch.CID, CMD_CANCEL, Empty, X_OK);
      if X_OK then
         Result := Success;
      else
         Result := Transport_Failure;
      end if;
   end Cancel;

   procedure CBOR_Exchange
     (Ch           : in  Channel;
      Request      : in  Bytes;
      Response     : out Bytes;
      Response_Len : out Index;
      Result       : out Status)
   is
   begin
      Exchange (Ch, CMD_CBOR, Request, Response, Response_Len, Result);
   end CBOR_Exchange;

   procedure Lemma_Single_Packet_Roundtrip
     (CID     : in     U32;
      Cmd     : in     Byte;
      Payload : in     Bytes;
      Buf     : in out Bytes)
   is
      Pkt      : HID_Report;
      State    : Reassembly_State;
      Outcome  : Feed_Outcome;
      KA_State : Keepalive_Status;
      Err_Code : Byte;
      Len      : constant Index := Index (Payload'Length);
   begin
      Build_Init_Packet (CID, Cmd, Payload, Pkt);
      Init_Reassembler (State, CID, Cmd);
      Feed_Packet (State, Buf, Pkt, Outcome, KA_State, Err_Code);
      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "ghost lemma inspects Outcome, State, and Buf");
      pragma Unreferenced (KA_State, Err_Code);
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Assert (Outcome = Message_Complete);
      pragma Assert (State.Complete and then State.Received = Len);
      pragma Assert (for all K in Index range 0 .. Len - 1 => Buf (K) = Payload (K));
   end Lemma_Single_Packet_Roundtrip;

end FIDO2.CTAPHID;
