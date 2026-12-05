with Ada.Text_IO;
with FIDO2;
with FIDO2.CTAPHID;

procedure Test_CTAPHID is
   use FIDO2;
   use FIDO2.CTAPHID;
   use type Byte;
   use type U16;
   use type U32;

   Passed : Natural := 0;

   procedure Check (Cond : Boolean; Name : String) is
   begin
      if not Cond then
         Ada.Text_IO.Put_Line ("FAIL: " & Name);
         raise Program_Error with Name;
      end if;
      Passed := Passed + 1;
   end Check;

   --  Scripted HID report queues for mock transport.
   Max_Q : constant := 256;
   type Report_Queue is array (1 .. Max_Q) of HID_Report;

   TX_Log   : Report_Queue := (others => (others => 0));
   TX_Count : Natural := 0;

   RX_Queue : Report_Queue := (others => (others => 0));
   RX_Head  : Positive := 1;
   RX_Count : Natural := 0;

   KA_Log   : array (1 .. 32) of Keepalive_Status := (others => Other);
   KA_Count : Natural := 0;

   procedure Reset_Queues is
   begin
      TX_Count := 0;
      RX_Head  := 1;
      RX_Count := 0;
      KA_Count := 0;
   end Reset_Queues;

   procedure Push_RX (Pkt : HID_Report) is
   begin
      RX_Count := RX_Count + 1;
      RX_Queue (RX_Count) := Pkt;
   end Push_RX;

   procedure Mock_Send (Report : in HID_Report; OK : out Boolean) is
   begin
      TX_Count := TX_Count + 1;
      TX_Log (TX_Count) := Report;
      OK := True;
   end Mock_Send;

   procedure Mock_Recv (Report : out HID_Report; OK : out Boolean) is
   begin
      if RX_Head > RX_Count then
         Report := (others => 0);
         OK := False;
         return;
      end if;
      Report := RX_Queue (RX_Head);
      RX_Head := RX_Head + 1;
      OK := True;
   end Mock_Recv;

   procedure Mock_Keepalive (State : in Keepalive_Status) is
   begin
      if KA_Count < KA_Log'Last then
         KA_Count := KA_Count + 1;
         KA_Log (KA_Count) := State;
      end if;
   end Mock_Keepalive;

   function Make_Channel return Channel is
   begin
      return
        (Send_Report       => Mock_Send'Unrestricted_Access,
         Recv_Report       => Mock_Recv'Unrestricted_Access,
         On_Keepalive      => Mock_Keepalive'Unrestricted_Access,
         CID               => 0,
         Protocol_Version  => 0,
         Device_Major      => 0,
         Device_Minor      => 0,
         Device_Build      => 0,
         Capabilities      => 0,
         Allocated         => False,
         Max_Keepalives    => 10,
         Max_Stale_Packets => 8);
   end Make_Channel;

   procedure Push_Fragmented_Response (CID : U32; Cmd : Byte; Payload : Bytes) is
      Pkt    : HID_Report;
      Offset : Index := Min_Index (Init_Data_Size, Index (Payload'Length));
   begin
      Build_Init_Packet (CID, Cmd, Payload, Pkt);
      Push_RX (Pkt);
      for Seq in Byte range 0 .. 127 loop
         exit when Offset >= Index (Payload'Length);
         Build_Cont_Packet (CID, Seq, Payload, Offset, Pkt);
         Push_RX (Pkt);
         Offset := Offset + Min_Index (Cont_Data_Size, Index (Payload'Length) - Offset);
      end loop;
   end Push_Fragmented_Response;

   procedure Test_Init_And_CID_Validation is
      Ch       : Channel := Make_Channel;
      Nonce    : constant Bytes_8 := (16#11#, 16#22#, 16#33#, 16#44#, 16#55#, 16#66#, 16#77#, 16#88#);
      Wrong_N  : constant Bytes_8 := (others => 16#99#);
      Res      : Status;
      Pkt      : HID_Report;
      Payload  : Bytes (0 .. 16) := (others => 0);
   begin
      --  1. Reject broadcast CID (0xFFFF_FFFF) returned by hostile device.
      Reset_Queues;
      Payload (0 .. 7) := Nonce;
      Write_BE32 (Payload, 8, Broadcast_CID);
      Payload (12) := 2;
      Build_Init_Packet (Broadcast_CID, CMD_INIT, Payload, Pkt);
      Push_RX (Pkt);

      Init (Ch, Nonce, Res);
      Check (Res = Invalid_Channel and then not Ch.Allocated,
             "INIT rejects Broadcast_CID allocation");

      --  2. Reject CID = 0 returned by hostile device.
      Reset_Queues;
      Write_BE32 (Payload, 8, 0);
      Build_Init_Packet (Broadcast_CID, CMD_INIT, Payload, Pkt);
      Push_RX (Pkt);

      Init (Ch, Nonce, Res);
      Check (Res = Invalid_Channel and then not Ch.Allocated,
             "INIT rejects zero CID allocation");

      --  3. Discard stale wrong-CID packet and wrong-nonce INIT, then accept valid INIT.
      Reset_Queues;
      --  Stale packet on foreign CID
      Pkt := (others => 0);
      Write_BE32 (Pkt, 0, 16#0102_0304#);
      Pkt (4) := CMD_CBOR;
      Push_RX (Pkt);

      --  INIT response with someone else's nonce
      Payload (0 .. 7) := Wrong_N;
      Write_BE32 (Payload, 8, 16#DEAD_BEEF#);
      Build_Init_Packet (Broadcast_CID, CMD_INIT, Payload, Pkt);
      Push_RX (Pkt);

      --  Valid INIT response for our nonce
      Payload (0 .. 7) := Nonce;
      Write_BE32 (Payload, 8, 16#0001_0002#);
      Payload (12) := 2;        --  protocol version
      Payload (13) := 5;        --  major
      Payload (14) := 7;        --  minor
      Payload (15) := 1;        --  build
      Payload (16) := CAP_WINK or CAP_CBOR;
      Build_Init_Packet (Broadcast_CID, CMD_INIT, Payload, Pkt);
      Push_RX (Pkt);

      Init (Ch, Nonce, Res);
      Check (Res = Success and then Channel_Ready (Ch), "INIT succeeds");
      Check (Ch.CID = 16#0001_0002#, "INIT allocated CID exact");
      Check (Ch.Protocol_Version = 2 and then Ch.Device_Major = 5 and then Ch.Device_Minor = 7,
             "INIT version fields exact");
      Check (TX_Count = 1 and then Read_BE32 (TX_Log (1), 0) = Broadcast_CID
             and then TX_Log (1) (4) = CMD_INIT and then TX_Log (1) (7 .. 14) = Nonce,
             "INIT TX packet wire format exact");
   end Test_Init_And_CID_Validation;

   procedure Test_Fragmentation_And_Keepalive is
      Ch       : Channel := Make_Channel;
      Req      : Bytes (0 .. 299);
      Exp_Resp : Bytes (0 .. 499);
      Resp     : Bytes (0 .. 1023);
      Resp_Len : Index;
      Res      : Status;
      Pkt      : HID_Report;
      KA_Proc  : constant Bytes (0 .. 0) := (0 => KA_Processing);
      KA_UP    : constant Bytes (0 .. 0) := (0 => KA_UP_Needed);
   begin
      Ch.CID := 16#1234_5678#;
      Ch.Allocated := True;

      for I in Req'Range loop
         Req (I) := Byte ((I * 7 + 3) mod 256);
      end loop;
      for I in Exp_Resp'Range loop
         Exp_Resp (I) := Byte ((I * 13 + 5) mod 256);
      end loop;

      Reset_Queues;

      --  Interleave KEEPALIVE(PROCESSING), wrong-CID stale packet, KEEPALIVE(UP_NEEDED),
      --  then INIT + CONT packets with another KEEPALIVE(PROCESSING) right in the middle!
      Build_Init_Packet (Ch.CID, CMD_KEEPALIVE, KA_Proc, Pkt);
      Push_RX (Pkt);

      Pkt := (others => 16#EE#);
      Write_BE32 (Pkt, 0, 16#9999_9999#);  --  wrong CID
      Push_RX (Pkt);

      Build_Init_Packet (Ch.CID, CMD_KEEPALIVE, KA_UP, Pkt);
      Push_RX (Pkt);

      --  INIT response packet (first 57 bytes)
      Build_Init_Packet (Ch.CID, CMD_CBOR, Exp_Resp, Pkt);
      Push_RX (Pkt);

      --  CONT SEQ 0 and SEQ 1
      Build_Cont_Packet (Ch.CID, 0, Exp_Resp, 57, Pkt);
      Push_RX (Pkt);
      Build_Cont_Packet (Ch.CID, 1, Exp_Resp, 57 + 59, Pkt);
      Push_RX (Pkt);

      --  KEEPALIVE right in the middle of multi-packet reassembly!
      Build_Init_Packet (Ch.CID, CMD_KEEPALIVE, KA_Proc, Pkt);
      Push_RX (Pkt);

      --  Wrong-CID packet right in the middle of reassembly!
      Pkt := (others => 16#AA#);
      Write_BE32 (Pkt, 0, 16#CAFE_BABE#);
      Push_RX (Pkt);

      --  Remaining CONT packets SEQ 2 .. 7
      declare
         Offset : Index := 57 + 2 * 59;
      begin
         for Seq in Byte range 2 .. 127 loop
            exit when Offset >= Index (Exp_Resp'Length);
            Build_Cont_Packet (Ch.CID, Seq, Exp_Resp, Offset, Pkt);
            Push_RX (Pkt);
            Offset := Offset + Min_Index (Cont_Data_Size, Index (Exp_Resp'Length) - Offset);
         end loop;
      end;

      CBOR_Exchange (Ch, Req, Resp, Resp_Len, Res);
      Check (Res = Success and then Resp_Len = 500, "multi-packet CBOR_Exchange succeeded");
      Check (Resp (0 .. 499) = Exp_Resp, "reassembled 500B payload exact despite keepalives");
      Check (KA_Count = 3
             and then KA_Log (1) = Processing
             and then KA_Log (2) = UP_Needed
             and then KA_Log (3) = Processing,
             "keepalive callbacks fired in exact order");
      --  TX for 300B request = 1 INIT (57B) + 5 CONT (4*59 + 7 = 243B) = 6 reports.
      Check (TX_Count = 6, "TX packet count for 300B request exact");
      Check (TX_Log (1) (4) = CMD_CBOR and then Read_BE16 (TX_Log (1), 5) = 300,
             "TX INIT header exact");
      for S in 0 .. 4 loop
         Check (TX_Log (2 + S) (4) = Byte (S), "TX CONT sequence monotonic");
      end loop;
   end Test_Fragmentation_And_Keepalive;

   procedure Test_Cancel_And_Errors is
      Ch       : Channel := Make_Channel;
      Req      : constant Bytes (0 .. 0) := (0 => 16#04#);
      Resp     : Bytes (0 .. 127);
      Resp_Len : Index;
      Res      : Status;
      Pkt      : HID_Report;
   begin
      Ch.CID := 16#2222_3333#;
      Ch.Allocated := True;

      --  1. CTAPHID_CANCEL
      Reset_Queues;
      Cancel (Ch, Res);
      Check (Res = Success and then TX_Count = 1
             and then Read_BE32 (TX_Log (1), 0) = Ch.CID
             and then TX_Log (1) (4) = CMD_CANCEL
             and then Read_BE16 (TX_Log (1), 5) = 0,
             "CTAPHID_CANCEL wire format exact");

      --  2. Out-of-order SEQ rejected
      Reset_Queues;
      declare
         Big : constant Bytes (0 .. 119) := (others => 16#42#);
      begin
         Build_Init_Packet (Ch.CID, CMD_CBOR, Big, Pkt);
         Push_RX (Pkt);
         Build_Cont_Packet (Ch.CID, 1, Big, 57, Pkt);  --  skipped SEQ 0!
         Push_RX (Pkt);
      end;
      CBOR_Exchange (Ch, Req, Resp, Resp_Len, Res);
      Check (Res = Malformed_Response and then Resp_Len = 0, "reject out-of-order SEQ");

      --  3. Bogus length > Max_Payload rejected
      Reset_Queues;
      Pkt := (others => 0);
      Write_BE32 (Pkt, 0, Ch.CID);
      Pkt (4) := CMD_CBOR;
      Write_BE16 (Pkt, 5, U16 (Max_Payload + 1));
      Push_RX (Pkt);
      CBOR_Exchange (Ch, Req, Resp, Resp_Len, Res);
      Check (Res = Malformed_Response and then Resp_Len = 0, "reject length > Max_Payload");

      --  4. Response larger than caller buffer rejected with Buffer_Too_Small
      Reset_Queues;
      Pkt := (others => 0);
      Write_BE32 (Pkt, 0, Ch.CID);
      Pkt (4) := CMD_CBOR;
      Write_BE16 (Pkt, 5, 200);
      Push_RX (Pkt);
      CBOR_Exchange (Ch, Req, Resp, Resp_Len, Res);
      Check (Res = Buffer_Too_Small and then Resp_Len = 0, "reject response > caller buffer");

      --  5. Keepalive budget exhaustion
      Reset_Queues;
      declare
         KA_UP : constant Bytes (0 .. 0) := (0 => KA_UP_Needed);
      begin
         Build_Init_Packet (Ch.CID, CMD_KEEPALIVE, KA_UP, Pkt);
         for I in 1 .. 15 loop
            Push_RX (Pkt);
         end loop;
      end;
      CBOR_Exchange (Ch, Req, Resp, Resp_Len, Res);
      Check (Res = Keepalive_Limit_Exceeded and then Resp_Len = 0, "keepalive budget enforced");

      --  6. CTAPHID_ERROR response mapping
      Reset_Queues;
      declare
         Err_Payload : constant Bytes (0 .. 0) := (0 => ERR_INVALID_SEQ);
      begin
         Build_Init_Packet (Ch.CID, CMD_ERROR, Err_Payload, Pkt);
         Push_RX (Pkt);
      end;
      CBOR_Exchange (Ch, Req, Resp, Resp_Len, Res);
      Check (Res = Invalid_Sequence and then Resp_Len = 0, "CTAPHID_ERROR mapped cleanly");

      --  7. CTAPHID_PING round-trip (exact 57B INIT boundary)
      Reset_Queues;
      declare
         Ping_Data : Bytes (0 .. 56);
      begin
         for I in Ping_Data'Range loop
            Ping_Data (I) := Byte (I);
         end loop;
         Push_Fragmented_Response (Ch.CID, CMD_PING, Ping_Data);
         Ping (Ch, Ping_Data, Resp, Resp_Len, Res);
         Check (Res = Success and then Resp_Len = 57 and then Resp (0 .. 56) = Ping_Data,
                "PING 57B boundary exact");
      end;
   end Test_Cancel_And_Errors;

begin
   Test_Init_And_CID_Validation;
   Test_Fragmentation_And_Keepalive;
   Test_Cancel_And_Errors;
   Ada.Text_IO.Put_Line ("test_ctaphid: ALL" & Natural'Image (Passed) & " checks PASSED");
end Test_CTAPHID;
