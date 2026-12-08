--------------------------- MODULE DiscardLifecycle --------------------------
EXTENDS Naturals, RetirementEvidence

CONSTANT Budget, RetryWhileLeased
VARIABLE d

(* src/idac/nexus.py (request_worker_discard, _discard_headless_handle,
   verify_retired_database); ida_nexus.handle.DatabaseHandle
   shutdown_database has its own RPC timeout. Fingerprints distinguish
   replacement, an in-place rewrite, and a size change independently.
   The device stays fixed. *)
Versions == {"missing", "old", "replacement", "rewrite", "resize"}
PresentVersions == Versions \ {"missing"}
Fingerprint(file) ==
    IF file = "missing" THEN <<0, 0, 0>>
    ELSE <<IF file = "replacement" THEN 2 ELSE 1,
           IF file = "resize" THEN 2 ELSE 1,
           IF file = "rewrite" THEN 2 ELSE 1>>

Init ==
    \E file \in {"missing", "old"}:
         d = [phase |-> "request", now |-> 0, actualPacked |-> file,
              observedPacked |-> file, checkpointBeforeLoss |-> "unknown",
              required |-> file # "missing", retrying |-> FALSE, released |-> FALSE,
              cleanAmbiguousRelease |-> FALSE, checkedAfterLoss |-> "unknown",
              finalReleased |-> FALSE, finalFiles |-> "unchecked", evidence |-> "none"]

Request ==
    /\ d.phase = "request" /\ d.now < Budget
    /\ \E delay \in {1, Budget + 1}, reply \in {"ack", "shared", "transport", "disconnect"}:
       d' = [d EXCEPT !.now = @ + delay,
             !.phase = CASE reply = "ack" -> "verify_release"
                         [] reply = "shared" -> "refusal_wait"
                         [] reply = "transport" \/ (reply = "disconnect" /\ d.retrying) -> "verify"
                         [] OTHER -> "failed",
             !.evidence = IF reply = "ack" THEN "reply" ELSE @,
             !.checkpointBeforeLoss = IF reply = "transport" /\ ~d.retrying THEN d.observedPacked ELSE @]

RefusalWait ==
    /\ d.phase = "refusal_wait"
    /\ \E packed \in Versions:
         d' = [d EXCEPT !.actualPacked = packed, !.now = @ + 1,
                 !.observedPacked = IF d.retrying THEN @ ELSE packed,
                 !.required = d.required \/ packed # "missing",
                 !.phase = IF d.now + 1 < Budget THEN "request" ELSE "failed"]

Verify ==
    /\ d.phase = "verify"
    /\ \E released, clean \in BOOLEAN, packed \in Versions:
           LET unchanged == clean /\ packed \in PresentVersions
                            /\ Fingerprint(packed) = Fingerprint(d.observedPacked)
               canRetry == RetryWhileLeased /\ d.now + 1 < Budget
           IN d' = [d EXCEPT !.now = @ + 1, !.actualPacked = packed, !.released = released,
                   !.phase = CASE released /\ unchanged -> "verify_release"
                              [] released -> "failed"
                              [] canRetry -> "request"
                              [] OTHER -> "failed",
                   !.evidence = IF released /\ unchanged THEN "fingerprint" ELSE @,
                   !.cleanAmbiguousRelease = released /\ clean,
                   !.checkedAfterLoss = IF released THEN packed ELSE @,
                   !.required = d.required \/ (~released /\ packed # "missing"),
                   !.retrying = ~released /\ canRetry]

Deadline ==
    /\ d.phase = "request" /\ d.now >= Budget
    /\ d' = [d EXCEPT !.phase = "failed"]

(* Verification happens after lease release. The file can disappear, be
   replaced, or be opened by a successor between evidence and this check.
   "closed" denotes a clean, unlocked database directory, including
   absence. "successor" denotes a proven different owner of the same path. *)
VerifyRelease ==
    /\ d.phase = "verify_release"
    /\ \E delay \in {0, 1, Budget + 1}, released \in BOOLEAN, packed \in Versions,
          files \in {"closed", "successor", "unpacked", "unidentified_owner"}:
        LET usable == files \in {"closed", "successor"} /\ (~d.required \/ packed # "missing")
        IN d' = [d EXCEPT !.now = @ + delay, !.released = d.released \/ released,
                 !.finalReleased = released, !.actualPacked = packed, !.finalFiles = files,
                 !.phase = CASE d.now + delay > Budget -> "late"
                             [] released /\ usable -> "returned"
                             [] OTHER -> "failed"]

Next == Request \/ RefusalWait \/ Verify \/ VerifyRelease \/ Deadline
Spec == Init /\ [][Next]_d

AmbiguousDiscardHasReleaseEvidence ==
    (d.evidence = "fingerprint") =>
        d.cleanAmbiguousRelease /\ d.released /\ d.checkedAfterLoss \in PresentVersions
        /\ d.checkedAfterLoss = d.checkpointBeforeLoss
PreservedAmbiguousDiscardIsConfirmed ==
    (d.cleanAmbiguousRelease /\ d.checkedAfterLoss \in PresentVersions /\
     d.checkedAfterLoss = d.checkpointBeforeLoss) => d.evidence = "fingerprint"
DiscardWithinBudget ==
    d.phase = "returned" => d.now <= Budget
FinalRetirementVerified ==
    LET proof == DiscardProven(d.evidence = "reply", d.checkedAfterLoss \in PresentVersions,
                               d.cleanAmbiguousRelease /\ d.checkedAfterLoss = d.checkpointBeforeLoss)
    IN VerifiedRetirement(d.finalReleased, d.finalFiles \in {"closed", "successor"},
                          d.required, d.actualPacked \in PresentVersions, proof)
SuccessfulDiscardVerified ==
    d.phase = "returned" => FinalRetirementVerified
VerifiedDiscardCompletesOnTime ==
    (d.finalFiles # "unchecked" /\ d.now <= Budget /\ FinalRetirementVerified) => d.phase = "returned"
LateEvidenceRetained ==
    d.phase = "late" => d.evidence # "none"
=============================================================================
