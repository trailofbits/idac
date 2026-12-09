---------------------------- MODULE CloseReceipts ----------------------------
CONSTANT IgnoreSaveOutcome
VARIABLE c

(* Model the reply for a selected record. HostedLifecycle, HostPublication
   and LegacyLifecycle cover admission, ownership and publication in detail.
   "replay" starts a new caller after the stopped record was verified and
   published. That caller can ask for a different outcome from the accepted
   shutdown. Legacy orphan recovery only completes a discard. *)
Init ==
    \E backend \in {"current", "legacy"}, route \in {"live", "recovery", "replay"},
       request \in {"save", "discard"}, decision \in {"save", "discard"},
       priorFile \in BOOLEAN:
        /\ ((backend = "legacy" /\ route = "recovery") => decision = "discard")
        /\ c = [backend |-> backend, route |-> route, request |-> request,
                decision |-> decision, phase |-> "retiring", priorFile |-> priorFile,
                packed |-> priorFile, components |-> FALSE, filesChanged |-> FALSE,
                saveEffect |-> FALSE, saveAck |-> FALSE, shutdownError |-> FALSE,
                released |-> FALSE, recorded |-> "none", result |-> "pending",
                reported |-> "none"]

Retire ==
    /\ c.phase = "retiring"
    /\ \E save \in IF c.decision = "save" THEN {"acked", "lost", "failed"} ELSE {"skipped"}:
        LET failed == save \in {"lost", "failed"}
            wrote == save \in {"acked", "lost"}
        IN /\ c' = [c EXCEPT !.saveEffect = wrote, !.saveAck = save = "acked",
                    !.shutdownError = failed, !.packed = @ \/ wrote,
                    !.phase = IF failed /\ c.backend = "legacy" THEN "returned" ELSE "releasing",
                    !.result = IF failed /\ c.backend = "legacy" THEN "error" ELSE @]

Release ==
    /\ c.phase = "releasing"
    /\ c' = [c EXCEPT !.phase = "verify", !.released = TRUE]

RecordShutdownError ==
    /\ c.backend = "current" /\ c.phase = "releasing" /\ ~c.shutdownError
    /\ c' = [c EXCEPT !.shutdownError = TRUE]

(* A packed file can disappear, or unpacked components can appear, after
   release. For a replay, this happens after the earlier stopped record
   was published. A single file change per trace is enough for this bound. *)
ChangeFiles ==
    /\ IF c.route = "replay" THEN c.phase = "reply" ELSE c.phase = "verify"
    /\ ~c.filesChanged
    /\ \E packed \in {FALSE, c.packed}, components \in BOOLEAN:
        /\ packed # c.packed \/ components
        /\ c' = [c EXCEPT !.packed = packed, !.components = components, !.filesChanged = TRUE]

VerifyAndPublish ==
    /\ c.phase = "verify" /\ c.released
    /\ LET packedRequired == c.saveAck \/ (c.backend = "current" /\ c.priorFile)
           valid == ~c.components /\ (c.packed \/ ~packedRequired)
       IN c' = [c EXCEPT !.recorded = IF valid THEN
                    (IF c.saveAck THEN "saved" ELSE "discarded") ELSE @,
                !.phase = IF valid THEN "reply" ELSE "returned",
                !.result = IF valid THEN @ ELSE "error"]

(* The current CLI trusts the stored stopped record on a replay. The legacy
   helper checks the files even on that path. Both return the historical
   outcome when a discard request finds an already-saved retirement. *)
Reply ==
    /\ c.phase = "reply"
    /\ LET hasRequiredFiles == ~c.components /\ (c.recorded # "saved" \/ c.packed)
           wrongOutcome == c.request = "save" /\ c.recorded # "saved" /\ ~IgnoreSaveOutcome
           priorError == c.backend = "current" /\ c.request = "save" /\ c.shutdownError
           failed == wrongOutcome \/ priorError \/ (c.backend = "legacy" /\ ~hasRequiredFiles)
       IN c' = [c EXCEPT !.phase = "returned", !.result = IF failed THEN "error" ELSE "ok",
                !.reported = IF failed THEN "none" ELSE c.recorded]

Next == Retire \/ RecordShutdownError \/ Release \/ ChangeFiles \/ VerifyAndPublish \/ Reply
Spec == Init /\ [][Next]_c

SaveSuccessRequiresAcknowledgement ==
    (c.result = "ok" /\ c.request = "save") => c.saveEffect /\ c.saveAck /\ c.reported = "saved"
SaveSuccessRequiresCleanShutdown ==
    (c.result = "ok" /\ c.request = "save") => ~c.shutdownError
SuccessRequiresReleasedWorker ==
    c.result = "ok" => c.released
ReceiptMatchesRetirement ==
    c.result = "ok" => c.reported = (IF c.saveAck THEN "saved" ELSE "discarded")
SuccessRequiresVerifiedFiles ==
    (c.result = "ok" /\ (c.route # "replay" \/ c.backend = "legacy")) =>
        ~c.components /\ (c.reported # "saved" \/ c.packed)
MatchingVerifiedCloseSucceeds ==
    LET packedRequired == c.saveAck \/ (c.backend = "current" /\ c.priorFile)
        matching == CASE c.request = "save" -> c.saveAck /\ ~c.shutdownError
                         [] c.request = "discard" -> ~c.saveAck
    (* Require completion from the retirement evidence even when verification
       never published a stopped record. *)
    IN (c.phase = "returned" /\ c.released /\ ~c.components /\ (c.packed \/ ~packedRequired) /\ matching)
       => c.result = "ok"

(* Candidate policies. TLC should find the documented current behavior. *)
SavedReceiptRequiresPackedFile ==
    (c.result = "ok" /\ c.reported = "saved") => c.packed
ReceiptRequiresNoUnpackedComponents ==
    c.result = "ok" => ~c.components
DiscardSuccessRequiresDiscardedOutcome ==
    (c.result = "ok" /\ c.request = "discard") => c.reported = "discarded"
=============================================================================
