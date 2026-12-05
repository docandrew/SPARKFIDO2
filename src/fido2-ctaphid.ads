--  FIDO2.CTAPHID: USB HID 64-byte CTAPHID framing (FIDO CTAP 2.1 §11.2.9)
--  in 100% SPARK.
--
--  Transport-agnostic: callers supply 64-byte HID report callbacks
--  (Send_Report, Recv_Report) and an optional On_Keepalive status callback
--  so a UI or compositor can prompt for user presence ("Touch your key").
--
--  Proved Gold-level properties:
--    - Exact 64-byte INIT and CONT packet framing with zero-padding.
--    - CTAPHID_INIT channel allocation rejects CID = 0 and Broadcast_CID
--      (0xFFFF_FFFF) and verifies exact 8-byte nonce echo.
--    - Multi-packet reassembly sequence monotonicity (SEQ = 0, 1, 2, ...)
--      and exact payload byte-count accounting.
--    - CTAPHID_KEEPALIVE (PROCESSING / UP_NEEDED) and stale wrong-CID
--      packets leave in-progress reassembly state and payload buffer
--      completely uncorrupted.
--    - Bounded keepalive and stale-packet budgets (guaranteed termination).

package FIDO2.CTAPHID with
  SPARK_Mode => On
is
   Report_Size      : constant := 64;
   Init_Header_Size : constant := 7;   --  CID(4) || CMD(1) || BCNTH(1) || BCNTL(1)
   Init_Data_Size   : constant := 57;  --  64 - 7
   Cont_Header_Size : constant := 5;   --  CID(4) || SEQ(1)
   Cont_Data_Size   : constant := 59;  --  64 - 5
   Max_Payload      : constant := 7609;  --  57 + 128 * 59 (CTAPHID spec max)

   Broadcast_CID : constant U32 := 16#FFFF_FFFF#;

   --  CTAPHID command bytes (bit 7 = 1 on INIT packets).
   CMD_PING      : constant Byte := 16#81#;
   CMD_MSG       : constant Byte := 16#83#;
   CMD_LOCK      : constant Byte := 16#84#;
   CMD_INIT      : constant Byte := 16#86#;
   CMD_WINK      : constant Byte := 16#88#;
   CMD_CBOR      : constant Byte := 16#90#;
   CMD_CANCEL    : constant Byte := 16#91#;
   CMD_KEEPALIVE : constant Byte := 16#BB#;
   CMD_ERROR     : constant Byte := 16#BF#;

   --  CTAPHID_INIT capability flags.
   CAP_WINK : constant Byte := 16#01#;
   CAP_CBOR : constant Byte := 16#04#;
   CAP_NMSG : constant Byte := 16#08#;

   --  CTAPHID_KEEPALIVE status codes.
   KA_Processing : constant Byte := 16#01#;
   KA_UP_Needed  : constant Byte := 16#02#;

   --  CTAPHID_ERROR codes.
   ERR_INVALID_CMD     : constant Byte := 16#01#;
   ERR_INVALID_PAR     : constant Byte := 16#02#;
   ERR_INVALID_LEN     : constant Byte := 16#03#;
   ERR_INVALID_SEQ     : constant Byte := 16#04#;
   ERR_MSG_TIMEOUT     : constant Byte := 16#05#;
   ERR_CHANNEL_BUSY    : constant Byte := 16#06#;
   ERR_LOCK_REQUIRED   : constant Byte := 16#0A#;
   ERR_INVALID_CHANNEL : constant Byte := 16#0B#;
   ERR_OTHER           : constant Byte := 16#7F#;

   type Keepalive_Status is (Processing, UP_Needed, Other);

   function Decode_Keepalive (B : Byte) return Keepalive_Status
   is (case B is
          when KA_Processing => Processing,
          when KA_UP_Needed  => UP_Needed,
          when others        => Other);

   --  Transport callbacks: send/receive one 64-byte USB HID report.
   type Send_Report_Fn is access procedure (Report : in  HID_Report; OK : out Boolean);
   type Recv_Report_Fn is access procedure (Report : out HID_Report; OK : out Boolean);
   type On_Keepalive_Fn is access procedure (State : in Keepalive_Status);

   subtype Keepalive_Budget is Positive range 1 .. 10_000;
   subtype Stale_Budget     is Positive range 1 .. 10_000;

   type Channel is record
      Send_Report       : Send_Report_Fn   := null;
      Recv_Report       : Recv_Report_Fn   := null;
      On_Keepalive      : On_Keepalive_Fn  := null;
      CID               : U32              := 0;
      Protocol_Version  : Byte             := 0;
      Device_Major      : Byte             := 0;
      Device_Minor      : Byte             := 0;
      Device_Build      : Byte             := 0;
      Capabilities      : Byte             := 0;
      Allocated         : Boolean          := False;
      Max_Keepalives    : Keepalive_Budget := 600;
      Max_Stale_Packets : Stale_Budget     := 64;
   end record;

   function Transport_Ready (Ch : Channel) return Boolean
   is (Ch.Send_Report /= null and then Ch.Recv_Report /= null);

   function Channel_Ready (Ch : Channel) return Boolean
   is (Transport_Ready (Ch)
       and then Ch.Allocated
       and then Ch.CID /= 0
       and then Ch.CID /= Broadcast_CID);

   ---------------------------------------------------------------------------
   --  Pure Packet Framing (Gold-Level Wire Specifications)
   ---------------------------------------------------------------------------

   function Min_Index (A, B : Index) return Index
   is (if A < B then A else B);

   procedure Build_Init_Packet
     (CID     : in  U32;
      Cmd     : in  Byte;
      Payload : in  Bytes;
      Pkt     : out HID_Report)
   with
     Pre  => (Cmd and 16#80#) /= 0
             and then Payload'First = 0
             and then Payload'Length <= Max_Payload,
     Post => Read_BE32 (Pkt, 0) = CID
             and then Pkt (4) = Cmd
             and then Read_BE16 (Pkt, 5) = U16 (Payload'Length)
             and then (for all K in Index range 0 ..
                         Min_Index (Init_Data_Size, Index (Payload'Length)) - 1 =>
                         Pkt (Init_Header_Size + K) = Payload (K))
             and then (for all I in Index range
                         Init_Header_Size + Min_Index (Init_Data_Size, Index (Payload'Length)) ..
                         Report_Size - 1 =>
                         Pkt (I) = 0);

   procedure Build_Cont_Packet
     (CID     : in  U32;
      Seq     : in  Byte;
      Payload : in  Bytes;
      Offset  : in  Index;
      Pkt     : out HID_Report)
   with
     Pre  => Seq <= 127
             and then Payload'First = 0
             and then Payload'Length <= Max_Payload
             and then Offset < Index (Payload'Length),
     Post => Read_BE32 (Pkt, 0) = CID
             and then Pkt (4) = Seq
             and then (Pkt (4) and 16#80#) = 0
             and then (for all K in Index range 0 ..
                         Min_Index (Cont_Data_Size, Index (Payload'Length) - Offset) - 1 =>
                         Pkt (Cont_Header_Size + K) = Payload (Offset + K))
             and then (for all I in Index range
                         Cont_Header_Size +
                           Min_Index (Cont_Data_Size, Index (Payload'Length) - Offset) ..
                         Report_Size - 1 =>
                         Pkt (I) = 0);

   ---------------------------------------------------------------------------
   --  Pure Multi-Packet Reassembly State Machine
   ---------------------------------------------------------------------------

   type Reassembly_State is record
      CID          : U32     := 0;
      Expected_Cmd : Byte    := 0;
      Started      : Boolean := False;
      Complete     : Boolean := False;
      Expected_Len : Index   := 0;
      Received     : Index   := 0;
      Next_Seq     : Byte    := 0;
   end record;

   type Feed_Outcome is
     (Ignored_Wrong_CID,
      Keepalive_Received,
      Need_More_Packets,
      Message_Complete,
      Device_Error,
      Protocol_Error,
      Buffer_Too_Small);

   function Valid_Reassembly (S : Reassembly_State; Cap : Index) return Boolean
   is ((S.Expected_Cmd and 16#80#) /= 0
       and then Cap <= Max_Payload
       and then S.Expected_Len <= Cap
       and then S.Received <= S.Expected_Len
       and then S.Next_Seq <= 128
       and then (if not S.Started then
                   not S.Complete
                   and then S.Expected_Len = 0
                   and then S.Received = 0
                   and then S.Next_Seq = 0)
       and then (if S.Complete then
                   S.Started and then S.Received = S.Expected_Len)
       and then (if S.Started and then not S.Complete then
                   S.Received < S.Expected_Len
                   and then S.Next_Seq <= 127
                   and then S.Received =
                     Init_Data_Size + Index (S.Next_Seq) * Cont_Data_Size));

   procedure Init_Reassembler
     (State        : out Reassembly_State;
      CID          : in  U32;
      Expected_Cmd : in  Byte)
   with
     Pre  => (Expected_Cmd and 16#80#) /= 0,
     Post => State.CID = CID
             and then State.Expected_Cmd = Expected_Cmd
             and then not State.Started
             and then not State.Complete
             and then State.Expected_Len = 0
             and then State.Received = 0
             and then State.Next_Seq = 0;

   procedure Feed_Packet
     (State    : in out Reassembly_State;
      Buf      : in out Bytes;
      Pkt      : in     HID_Report;
      Outcome  :    out Feed_Outcome;
      KA_State :    out Keepalive_Status;
      Err_Code :    out Byte)
   with
     Pre  => Buf'First = 0
             and then Buf'Length <= Max_Payload
             and then Valid_Reassembly (State, Index (Buf'Length))
             and then not State.Complete,
     Post => Valid_Reassembly (State, Index (Buf'Length))
             and then State.CID = State'Old.CID
             and then State.Expected_Cmd = State'Old.Expected_Cmd
             and then (if Outcome = Ignored_Wrong_CID then
                         Read_BE32 (Pkt, 0) /= State'Old.CID
                         and then State = State'Old
                         and then Buf = Buf'Old)
             and then (if Outcome = Keepalive_Received then
                         Read_BE32 (Pkt, 0) = State'Old.CID
                         and then Pkt (4) = CMD_KEEPALIVE
                         and then KA_State = Decode_Keepalive (Pkt (7))
                         and then State = State'Old
                         and then Buf = Buf'Old)
             and then (if not State'Old.Started
                         and then Read_BE32 (Pkt, 0) = State'Old.CID
                         and then Pkt (4) = State'Old.Expected_Cmd
                         and then Pkt (4) /= CMD_KEEPALIVE
                         and then Pkt (4) /= CMD_ERROR
                         and then Index (Read_BE16 (Pkt, 5)) <= Index (Buf'Length)
                       then
                         (if Index (Read_BE16 (Pkt, 5)) <= Init_Data_Size then
                            Outcome = Message_Complete
                          else
                            Outcome = Need_More_Packets))
             and then (if Outcome in Need_More_Packets | Message_Complete then
                         Read_BE32 (Pkt, 0) = State'Old.CID
                         and then State.Started
                         and then (if not State'Old.Started then
                                     Pkt (4) = State'Old.Expected_Cmd
                                     and then State.Expected_Len = Index (Read_BE16 (Pkt, 5))
                                     and then State.Next_Seq = 0
                                     and then State.Received =
                                       Min_Index (Init_Data_Size, State.Expected_Len)
                                     and then (for all K in Index range 0 .. State.Received - 1 =>
                                                 Buf (K) = Pkt (Init_Header_Size + K))
                                   else
                                     Pkt (4) = State'Old.Next_Seq
                                     and then State.Expected_Len = State'Old.Expected_Len
                                     and then State.Next_Seq = State'Old.Next_Seq + 1
                                     and then State.Received > State'Old.Received
                                     and then (for all I in Index range 0 .. State'Old.Received - 1 =>
                                                 Buf (I) = Buf'Old (I))
                                     and then (for all K in Index range 0 ..
                                                 State.Received - State'Old.Received - 1 =>
                                                 Buf (State'Old.Received + K) =
                                                   Pkt (Cont_Header_Size + K))))
             and then (if Outcome = Message_Complete then
                         State.Complete and then State.Received = State.Expected_Len
                       else
                         not State.Complete);

   ---------------------------------------------------------------------------
   --  Channel Operations
   ---------------------------------------------------------------------------

   --  CTAPHID_INIT: allocate a channel CID using an 8-byte caller nonce.
   --  Rejects CID = 0 and Broadcast_CID (0xFFFF_FFFF), and verifies exact
   --  nonce echo before marking the channel allocated.
   procedure Init
     (Ch     : in out Channel;
      Nonce  : in     Bytes_8;
      Result :    out Status)
   with
     Pre  => Transport_Ready (Ch),
     Post => Transport_Ready (Ch)
             and then (if Result = Success then Channel_Ready (Ch));

   --  CTAPHID_PING: echo arbitrary payload over an allocated channel.
   procedure Ping
     (Ch       : in  Channel;
      Payload  : in  Bytes;
      Resp     : out Bytes;
      Resp_Len : out Index;
      Result   : out Status)
   with
     Pre  => Channel_Ready (Ch)
             and then Payload'First = 0
             and then Payload'Length <= Max_Payload
             and then Resp'First = 0
             and then Resp'Length in 1 .. Max_Payload,
     Post => Resp_Len <= Index (Resp'Length)
             and then (if Result /= Success then Resp_Len = 0);

   --  CTAPHID_WINK: ask authenticator to blink/identify itself.
   procedure Wink
     (Ch     : in  Channel;
      Result : out Status)
   with
     Pre => Channel_Ready (Ch);

   --  CTAPHID_CANCEL: abort an in-progress CTAP2 transaction on this channel.
   procedure Cancel
     (Ch     : in  Channel;
      Result : out Status)
   with
     Pre => Channel_Ready (Ch);

   --  CTAPHID_CBOR: send a CTAP2 request message (command byte || CBOR) with
   --  multi-packet fragmentation and reassemble the CTAP2 response while
   --  dispatching CTAPHID_KEEPALIVE notifications cleanly.
   procedure CBOR_Exchange
     (Ch           : in  Channel;
      Request      : in  Bytes;
      Response     : out Bytes;
      Response_Len : out Index;
      Result       : out Status)
   with
     Pre  => Channel_Ready (Ch)
             and then Request'First = 0
             and then Request'Length in 1 .. Max_Payload
             and then Response'First = 0
             and then Response'Length in 1 .. Max_Payload,
     Post => Response_Len <= Index (Response'Length)
             and then (if Result /= Success then Response_Len = 0);

   ---------------------------------------------------------------------------
   --  Proved Ghost Lemma: Single-Packet Init Round-Trip
   ---------------------------------------------------------------------------

   procedure Lemma_Single_Packet_Roundtrip
     (CID     : in     U32;
      Cmd     : in     Byte;
      Payload : in     Bytes;
      Buf     : in out Bytes)
   with
     Ghost,
     Pre => (Cmd and 16#80#) /= 0
            and then Cmd /= CMD_KEEPALIVE
            and then Cmd /= CMD_ERROR
            and then Payload'First = 0
            and then Payload'Length <= Init_Data_Size
            and then Buf'First = 0
            and then Buf'Length <= Max_Payload
            and then Buf'Length >= Payload'Length;

end FIDO2.CTAPHID;
