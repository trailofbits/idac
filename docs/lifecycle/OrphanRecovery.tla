---------------------------- MODULE OrphanRecovery --------------------------
VARIABLE o

(* host.py (_recover_shutdown, _OwnedWorker.retire, _publish_retirement_state)
   and nexus.py (DiscardCleanup, verify_retired_database). The exact worker
   identity has been checked. This suffix models one transient publication
   failure before replacement per record and a worker that acknowledges discard.
   Other provider outcomes are covered by DiscardLifecycle. *)
Init ==
    \E packed, required \in BOOLEAN:
         o = [phase |-> "entry", packed |-> packed, required |-> required,
              sawCheckpoint |-> required, inspectionInterrupted |-> FALSE,
              attempted |-> FALSE, attached |-> TRUE, exactReleased |-> FALSE,
              acknowledged |-> FALSE, acknowledgementWriteFailed |-> FALSE,
              fileState |-> IF packed THEN "packed" ELSE "missing",
              snapshot |-> "none", snapshotPacked |-> FALSE, successor |-> FALSE,
              result |-> "pending"]

ObserveEntry ==
    /\ o.phase = "entry"
    /\ o' = [o EXCEPT !.phase = "entry_record", !.sawCheckpoint = o.required \/ o.packed]

PublishEntry ==
    /\ o.phase = "entry_record"
    /\ \E transientFailure \in BOOLEAN:
         o' = [o EXCEPT !.phase = IF transientFailure THEN "retry_entry_record" ELSE "inspect",
               !.required = IF transientFailure THEN @ ELSE o.sawCheckpoint]

(* The caller still reports the first publication failure after retry.
   Its lease is released before a fresh caller reads the durable record. *)
RetryEntry ==
    /\ o.phase = "retry_entry_record"
    /\ o' = [o EXCEPT !.phase = "first_caller_failed", !.required = o.sawCheckpoint, !.attached = FALSE]

FreshCaller ==
    /\ o.phase = "first_caller_failed"
    /\ \E packed \in BOOLEAN:
         o' = [o EXCEPT !.phase = "inspect", !.attached = TRUE, !.packed = packed,
               !.fileState = IF packed THEN "packed" ELSE "missing",
               !.required = o.required \/ packed, !.sawCheckpoint = o.sawCheckpoint \/ packed]

Inspect ==
    /\ o.phase = "inspect"
    /\ \E interrupted \in BOOLEAN:
         o' = [o EXCEPT !.phase = "discard", !.inspectionInterrupted = interrupted]

Discard ==
    /\ o.phase = "discard"
    /\ o' = [o EXCEPT !.phase = "ack_record", !.attempted = TRUE]

PublishAck ==
    /\ o.phase = "ack_record"
    /\ \E transientFailure \in BOOLEAN:
         o' = [o EXCEPT !.phase = IF transientFailure THEN "retry_ack_record" ELSE "release",
               !.acknowledged = ~transientFailure, !.acknowledgementWriteFailed = transientFailure]

RetryAck ==
    /\ o.phase = "retry_ack_record"
    /\ o' = [o EXCEPT !.phase = "release", !.acknowledged = TRUE]

Release ==
    /\ o.phase = "release"
    /\ o' = [o EXCEPT !.phase = IF o.acknowledgementWriteFailed THEN "first_ack_caller_failed" ELSE "probe",
              !.attached = FALSE, !.exactReleased = TRUE]

(* A fresh caller observes the acknowledgement after the earlier caller
   reported the I/O failure and released the worker. *)
RecoverAcknowledged ==
    /\ o.phase = "first_ack_caller_failed"
    /\ o' = [o EXCEPT !.phase = IF o.acknowledged THEN "probe" ELSE "returned",
              !.result = IF o.acknowledged THEN @ ELSE "unconfirmed"]

ProbeFiles ==
    /\ o.phase = "probe"
    /\ \E locked \in BOOLEAN:
         LET observed == IF locked THEN "in_use" ELSE o.fileState
         IN o' = [o EXCEPT !.phase = IF locked THEN "discover_successor" ELSE "verify",
                   !.fileState = observed, !.snapshot = observed, !.snapshotPacked = o.packed]

(* Successor discovery can overlap a checkpoint deletion or teardown.
   Both the actual files and the refreshed view are represented. *)
DiscoverSuccessor ==
    /\ o.phase = "discover_successor"
    /\ \E found, packed, stillOpen \in BOOLEAN:
         LET fileState == IF stillOpen THEN "in_use" ELSE IF packed THEN "packed" ELSE "missing"
         IN o' = [o EXCEPT !.phase = "verify", !.successor = found, !.packed = packed,
                   !.fileState = fileState, !.snapshot = fileState, !.snapshotPacked = packed]

Verify ==
    /\ o.phase = "verify"
    /\ LET usable == o.snapshot = "packed" \/ (o.snapshot = "in_use" /\ o.successor)
                      \/ (o.snapshot = "missing" /\ ~o.required)
        IN o' = [o EXCEPT !.phase = "returned",
                  !.result = IF usable /\ (~o.required \/ o.snapshotPacked) THEN "stopped" ELSE "unconfirmed"]

Next ==
    ObserveEntry \/ PublishEntry \/ RetryEntry \/ FreshCaller \/ Inspect \/ Discard \/ PublishAck \/
    RetryAck \/ Release \/ RecoverAcknowledged \/ ProbeFiles \/ DiscoverSuccessor \/ Verify
Spec == Init /\ [][Next]_o
ProgressSpec == Spec /\ WF_o(Next)
EventuallySettlesRecovery == <> (o.phase = "returned")

InspectionCancellationSettlesCustody ==
    (o.phase = "returned" /\ o.inspectionInterrupted) => o.attempted /\ o.exactReleased /\ ~o.attached
RetirementAckSurvivesTransientFailure ==
    (o.exactReleased /\ o.acknowledgementWriteFailed) => o.acknowledged
CloseUsesCurrentSuccessorEvidence ==
    o.result = "stopped" =>
        (o.fileState = "packed" \/ (o.fileState = "in_use" /\ o.successor) \/
         (o.fileState = "missing" /\ ~o.required)) /\ (~o.required \/ o.packed)
PackedCheckpointRequirementSurvivesRetry ==
    (o.result = "stopped" /\ o.sawCheckpoint) => o.packed
=============================================================================
