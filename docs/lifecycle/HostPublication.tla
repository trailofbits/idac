---------------------------- MODULE HostPublication --------------------------
EXTENDS Naturals

CONSTANT CutBudget
VARIABLE p

(* src/idac/host.py (_OwnedWorker, _publish_retirement_state,
   _recover_shutdown, _serve, _stopped_result). This module models the
   host's record across process interruption while HostedLifecycle
   models who may act. A failure after replace can leave new bytes visible.
   The owner retries a record write immediately and preserves the failure.
   The absolute process crash prevents any further owner writes. *)
Init ==
   p = [phase |-> "checkpoint", packed |-> FALSE, memorySave |-> FALSE,
        storedSave |-> FALSE, retired |-> FALSE, memoryRetirement |-> "none",
        storedRetirement |-> "none", released |-> FALSE, storedStopped |-> FALSE,
        requester |-> "none", result |-> "pending", cuts |-> 0, retry |-> FALSE,
        writes |-> 0, shutdownError |-> FALSE]

SaveCheckpoint ==
    /\ p.phase = "checkpoint"
    /\ \E result \in {"normal", "lost_before", "lost_after"}:
         p' = [p EXCEPT !.phase = IF result = "normal" THEN "save_record" ELSE "dispose",
               !.packed = result # "lost_before", !.writes = @ + 1,
               !.memorySave = result = "normal", !.shutdownError = result # "normal"]

(* Retry can succeed after a reported I/O or signal failure. The owner
   handles that failure through its retirement cleanup. *)
Publish ==
    /\ p.phase \in {"save_record", "retirement_record", "stopped_record"}
    /\ \E effect \in {"ok", "failure_before", "failure_after"}:
       LET failed == effect # "ok"
           visible == effect # "failure_before"
           samePhase == failed /\ ~p.retry /\ p.phase # "stopped_record"
       IN /\ ~failed \/ p.cuts < CutBudget
          /\ p' = [p EXCEPT !.retry = samePhase,
             !.cuts = @ + (IF failed THEN 1 ELSE 0),
             !.storedSave = IF visible THEN p.memorySave ELSE @,
             !.storedRetirement = IF visible THEN p.memoryRetirement ELSE @,
             !.storedStopped = visible /\ p.phase = "stopped_record",
             !.phase = CASE samePhase -> p.phase
                         [] p.phase = "save_record" -> "dispose"
                         [] p.phase = "retirement_record" -> "release"
                         [] visible -> "owner_finished"
                         [] OTHER -> "orphaned"]

Dispose ==
    /\ p.phase = "dispose" /\ ~p.retired
    /\ p' = [p EXCEPT !.retired = TRUE,
             !.memoryRetirement = IF p.memorySave THEN "saved" ELSE "discarded",
             !.phase = "retirement_record", !.retry = FALSE]

Release ==
    /\ p.phase = "release"
    /\ p' = [p EXCEPT !.released = TRUE, !.phase = "stopped_record"]

InterruptOwner ==
    /\ p.phase \in {"checkpoint", "save_record", "dispose", "retirement_record", "release", "stopped_record"}
    /\ p.cuts < CutBudget
    /\ p' = [p EXCEPT !.phase = "orphaned", !.cuts = @ + 1, !.retry = FALSE,
              !.memorySave = p.storedSave, !.memoryRetirement = p.storedRetirement]

OrphanRelease ==
    /\ p.phase = "orphaned" /\ p.retired /\ ~p.released
    /\ p' = [p EXCEPT !.released = TRUE]

Recover ==
    /\ p.phase = "orphaned"
    /\ \E intent \in {"save", "discard"}:
         LET proof == p.storedRetirement # "none"
             canDiscard == p.storedSave \/ intent = "discard"
         IN p' = [p EXCEPT !.requester = intent,
              !.phase = CASE proof /\ p.released -> "publish_recovered"
                          [] canDiscard /\ ~p.retired -> "dispose"
                          [] OTHER -> "reported",
              !.result = IF (proof /\ p.released) \/ (canDiscard /\ ~p.retired)
                         THEN @ ELSE "unconfirmed"]

RecordRecovered ==
    /\ p.phase = "publish_recovered"
    /\ p' = [p EXCEPT !.storedStopped = TRUE, !.phase = "owner_finished"]

Observe ==
    /\ p.phase = "owner_finished"
    /\ p' = [p EXCEPT !.phase = "reported",
             !.result = IF (p.requester # "discard" /\ p.shutdownError)
                           \/ (p.requester = "save" /\ p.storedRetirement # "saved")
                         THEN "unconfirmed" ELSE "ok"]

Next ==
    SaveCheckpoint \/ Publish \/ Dispose \/ Release \/ InterruptOwner
    \/ OrphanRelease \/ Recover \/ RecordRecovered \/ Observe
Spec == Init /\ [][Next]_p

ReleaseBeforeRecoveredSuccess ==
    p.result = "ok" => p.released /\ p.storedStopped
RecoveryNeverReplaysSave ==
    p.writes <= 1
SaveRecordImpliesCheckpoint ==
    (p.storedSave \/ p.storedRetirement = "saved") => p.packed
RecoveredSaveRequiresProof ==
    (p.requester = "save" /\ p.result = "ok") => p.storedRetirement = "saved"
=============================================================================
