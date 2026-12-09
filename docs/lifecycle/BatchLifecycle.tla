--------------------------- MODULE BatchLifecycle ---------------------------
EXTENDS Naturals, Sequences

CONSTANT MaxFaults, Steps
VARIABLE b

(* Source: src/idac/cli/batch.py (run, BatchFinalization, BatchJournal),
   src/idac/cli/main.py (main), and src/idac/output.py.
   A transition with a fault carries the effect that was visible when it
   raised. boundary transitions are Python statements between try regions.
   "interrupt" represents KeyboardInterrupt. A row error is a handled
   NexusSessionError or CliUserError, not a fatal exception. *)
None == "none"
NoFailure == [phase |-> "none", kind |-> None]
Failure(phase, kind) == [phase |-> phase, kind |-> kind]
Can(kind) == kind = None \/ b.faults < MaxFaults
Used(kind) == b.faults + (IF kind = None THEN 0 ELSE 1)
Add(phase, kind) ==
    IF kind = None THEN b.failures ELSE Append(b.failures, Failure(phase, kind))

Init ==
    b = [phase |-> "initial", completed |-> 0, rows |-> 0, checkpoint |-> 0,
         saved |-> 0, latest |-> "absent", journalStage |-> "none",
         outputFault |-> NoFailure, closeFault |-> NoFailure,
         terminal |-> NoFailure, failures |-> <<>>,
         closed |-> FALSE, persistence |-> "unknown", ack |-> FALSE,
         warned |-> FALSE, exit |-> 255, faults |-> 0, boundary |-> "none", terminalAttempts |-> 0]

(* Publish the initial journal before executing any child. *)
PublishInitial ==
    /\ b.phase = "initial"
    /\ \E effect \in {"success", "io_before", "io_after", "interrupt_before", "interrupt_after"}:
         LET kind == CASE effect = "success" -> None
                       [] effect \in {"io_before", "io_after"} -> "io"
                       [] OTHER -> "interrupt"
         IN /\ Can(kind)
            /\ b' = [b EXCEPT !.phase = IF kind = None THEN "before_line" ELSE "close",
                !.latest = IF effect \in {"success", "io_after", "interrupt_after"} THEN "pending" ELSE @,
                !.terminal = Failure("batch_initialization", kind),
                !.failures = Add("batch_initialization", kind), !.faults = Used(kind)]

(* The run-level guard includes the loop boundaries. The per-line
   checkpoint keeps the completed row before delivering SIGINT.
   Interruption outside the guarded publication region trips main's
   stale-journal warning if the terminal write is still pending. *)
BetweenRegions ==
    /\ b.phase \in {"before_line", "checkpoint", "before_terminal"}
    /\ Can("interrupt")
    /\ LET stage == CASE b.phase = "checkpoint" -> "batch_checkpoint"
                        [] b.phase = "before_terminal" -> "batch_output"
                        [] OTHER -> "batch_execution"
       IN b' = [b EXCEPT !.phase = IF b.phase = "before_terminal" THEN "repair" ELSE "close",
        !.boundary = b.phase,
        !.rows = @ + (IF b.phase = "checkpoint" THEN 1 ELSE 0),
        !.outputFault = IF b.phase = "before_terminal" THEN Failure(stage, "interrupt") ELSE @,
        !.terminal = IF b.terminal.kind = None THEN Failure(stage, "interrupt") ELSE @,
        !.failures = Add(stage, "interrupt"), !.faults = Used("interrupt")]

EnterLine ==
    /\ b.phase = "before_line"
    /\ b' = [b EXCEPT !.phase = IF b.rows < Steps THEN "execution" ELSE "before_close"]

(* Capture a response or report a per-line failure. BatchInputs models the
   choice of reader and input rejection before dispatch. The run includes
   successful headless writes. An interrupted request does not increment
   the confirmed successful-effect count. *)
ExecuteLine ==
    /\ b.phase = "execution"
    /\ \E kind \in {None, "handled", "ordinary", "interrupt"}:
         /\ Can(kind)
         /\ b' = [b EXCEPT !.phase = IF kind = None THEN "child_output" ELSE "checkpoint",
              !.completed = @ + (IF kind = None THEN 1 ELSE 0),
              !.terminal = IF kind \in {"ordinary", "interrupt"} THEN Failure("batch_execution", kind) ELSE @,
              !.failures = Add("batch_execution", kind), !.faults = Used(kind)]

(* Optional child output. An OSError alone permits later rows. *)
ChildOutput ==
    /\ b.phase = "child_output"
    /\ \E kind \in {None, "io", "ordinary", "interrupt"}:
         /\ Can(kind)
         /\ b' = [b EXCEPT !.phase = "checkpoint",
              !.terminal = IF kind \in {"ordinary", "interrupt"} THEN Failure("child_output", kind) ELSE @,
              !.failures = Add("child_output", kind), !.faults = Used(kind)]

(* Record the row in memory and attempt its checkpoint. *)
Checkpoint ==
    /\ b.phase = "checkpoint"
    /\ \E effect \in {"success", "io_before", "io_after", "interrupt_before", "interrupt_after"}:
         LET kind == CASE effect = "success" -> None
                       [] effect \in {"io_before", "io_after"} -> "io"
                       [] OTHER -> "interrupt"
         IN /\ Can(kind)
            /\ b' = [b EXCEPT !.phase =
                IF kind # None \/ b.terminal.kind # None \/ b.rows + 1 = Steps THEN "before_close" ELSE "before_line",
                !.rows = @ + 1,
                !.checkpoint = IF effect \in {"success", "io_after", "interrupt_after"} THEN b.rows + 1 ELSE @,
                !.terminal = IF b.terminal.kind = None /\ kind # None
                             THEN Failure("batch_checkpoint", kind) ELSE @,
                !.failures = Add("batch_checkpoint", kind), !.faults = Used(kind)]

EnterClose ==
    /\ b.phase = "before_close"
    /\ b' = [b EXCEPT !.phase = "close"]

(* Session finalization precedes terminal output. A local interrupt
   may arrive before provider save or after it. *)
Close ==
    /\ b.phase = "close"
    /\ \E kind \in {None, "io", "interrupt"}, checkpointed \in BOOLEAN:
         /\ Can(kind)
         /\ (kind = None => checkpointed)
         /\ b' = [b EXCEPT !.phase = "before_terminal", !.closed = TRUE,
              !.saved = IF checkpointed THEN b.completed ELSE @,
              !.persistence = IF kind = None THEN "confirmed" ELSE "unconfirmed",
              !.closeFault = Failure("database_save_or_session_close", kind),
              !.terminal = IF b.terminal.kind = None /\ kind = "interrupt"
                           THEN Failure("database_save_or_session_close", kind) ELSE @,
              !.failures = Add("database_save_or_session_close", kind), !.faults = Used(kind)]

EnterTerminal ==
    /\ b.phase = "before_terminal"
    /\ b' = [b EXCEPT !.phase = "publish"]

ReportStatus(primary) ==
    IF primary.kind = "interrupt" THEN "interrupted"
    ELSE IF primary.kind = None THEN "ok" ELSE "failed"

Interrupts == {i \in 1..Len(b.failures): b.failures[i].kind = "interrupt"}
FirstInterrupt == CHOOSE i \in Interrupts: \A j \in Interrupts: i <= j

(* The first write can replace the journal before its sync fails.
   Only journal publication is attempted again. *)
PublishTerminal ==
    /\ b.phase \in {"publish", "repair"}
    /\ \E effect \in {"success", "io_before", "io_after", "interrupt_before",
                      "interrupt_after", "ordinary_before", "ordinary_after"}:
       LET kind == CASE effect = "success" -> None
                     [] effect \in {"io_before", "io_after"} -> "io"
                     [] effect \in {"ordinary_before", "ordinary_after"} -> "ordinary"
                     [] OTHER -> "interrupt"
           visible == effect \in {"success", "io_after", "interrupt_after", "ordinary_after"}
           past == IF b.terminal.kind = None THEN b.closeFault ELSE b.terminal
           primary == IF Interrupts # {} THEN b.failures[FirstInterrupt]
                      ELSE IF past.kind = None /\ b.phase = "repair" THEN b.outputFault ELSE past
           repair == b.phase = "publish" /\ kind \in {"io", "interrupt"}
       IN /\ Can(kind)
          /\ b' = [b EXCEPT !.phase = IF repair THEN "repair" ELSE "return",
               !.latest = IF visible THEN ReportStatus(primary) ELSE @,
               !.journalStage = IF visible THEN primary.phase ELSE @,
               !.checkpoint = IF visible THEN b.rows ELSE @,
               !.ack = kind = None,
               !.warned = kind # None /\ ~repair,
               !.outputFault = IF b.phase = "publish" THEN Failure("batch_output", kind) ELSE @,
               !.failures = Add("batch_output", kind), !.faults = Used(kind), !.terminalAttempts = @ + 1]

(* Return and CLI exit use the same cancellation priority as publication. *)
Return ==
    /\ b.phase = "return"
    /\ \E lateSignal \in BOOLEAN:
         /\ (~lateSignal \/ Can("interrupt"))
         /\ b' = [b EXCEPT !.phase = "returned",
              !.faults = IF lateSignal THEN Used("interrupt") ELSE @,
              !.warned = b.warned \/ (lateSignal /\ ~b.ack),
              !.exit = IF Interrupts # {} \/ (lateSignal /\ ~b.ack) THEN 130
                       ELSE IF Len(b.failures) > 0 THEN 1 ELSE 0]

Next ==
    PublishInitial \/ BetweenRegions \/ EnterLine \/ ExecuteLine \/ ChildOutput
    \/ Checkpoint \/ EnterClose \/ Close \/ EnterTerminal \/ PublishTerminal \/ Return
Spec == Init /\ [][Next]_b
ProgressSpec == Spec /\ WF_b(Next)
EventuallyReturns == <> (b.phase = "returned")

(* Batch contracts in README.md. A failed repair can leave a visible older
   journal. Its explicit warning is the alternate acceptable outcome. *)
CancellationStatus ==
    (b.phase = "returned" /\ b.ack /\ b.exit = 130) => b.latest = "interrupted"
CancellationStage ==
    (b.phase = "returned" /\ b.ack /\ b.exit = 130) =>
        (b.latest = "interrupted" => b.journalStage = b.failures[FirstInterrupt].phase)
TerminalRecord ==
    (b.phase = "returned" /\ b.exit = 130 /\ (b.latest # "absent" \/ b.saved > 0)) =>
        (b.ack \/ b.warned)
SaveHasPublishedRow ==
    (b.phase = "returned" /\ b.saved > 0 /\ ~b.warned) => b.saved <= b.checkpoint
ClosedBeforeTerminal ==
    b.latest \in {"ok", "failed", "interrupted"} => b.closed
ConfirmedPersistence ==
    b.persistence = "confirmed" => b.closed /\ b.saved = b.completed /\ b.closeFault.kind = None
TerminalIOFailureRetries ==
    (b.phase = "returned" /\ b.outputFault.kind = "io") => b.terminalAttempts = 2
=============================================================================
