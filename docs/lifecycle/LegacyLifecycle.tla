---------------------------- MODULE LegacyLifecycle ---------------------------
EXTENDS Naturals, RetirementEvidence

VARIABLE m

(* close-legacy-host.py (active_hosts, discard_orphan, close_host).
   Only the orphan-worker branch is specific to migration.
   The live legacy handoff uses the ready -> stopping rules in idac
   0.20.0. Bound the wait to two definitive refusals, one peer save, and
   one interrupted receipt publication. A lost reply may leave work in
   progress or leave the worker accepting new requests. *)
Init ==
    \E requestedDiscard, priorDiscardIntent \in BOOLEAN, packed \in {"original", "absent"}:
         m = [phase |-> "discovery", worker |-> "live",
              state |-> "stopping", ack |-> FALSE, packed |-> packed,
              checkpoint |-> "none", replyLost |-> FALSE, ambiguousGeneration |-> "none",
              packedRequired |-> packed # "absent",
              components |-> TRUE, request |-> "none", refusals |-> 0,
              publicationInterrupted |-> FALSE,
              result |-> "pending", decision |-> priorDiscardIntent, discardRequested |-> requestedDiscard]

(* A past discard could have executed before reply delivery. The worker
   can die before finishing IDA's file cleanup. *)
WorkerLeaves ==
    /\ m.worker \in {"live", "draining"}
    /\ \E clean \in BOOLEAN:
         m' = [m EXCEPT !.worker = "released", !.components = ~clean,
               !.ambiguousGeneration = IF m.phase = "send" /\ ~m.replyLost THEN m.packed ELSE @,
               !.replyLost = @ \/ m.phase = "send",
               !.phase = IF m.phase \in {"send", "retry"} THEN "discovery" ELSE @]

ChooseClose ==
    /\ m.phase = "discovery"
    /\ \E kind \in {"automatic", "exact"}:
       LET skipped == kind = "automatic" /\ m.worker = "released" /\ ~m.ack
                      /\ m.checkpoint = "none" /\ ~m.components /\ ~m.decision
           authorized == m.discardRequested \/ m.decision
       IN m' = [m EXCEPT !.request = kind,
                 !.phase = IF ~skipped /\ authorized THEN "recover" ELSE "returned",
                 !.result = IF skipped THEN "no_sessions" ELSE IF authorized THEN @ ELSE "error"]

SnapshotBeforeSend ==
    /\ m.phase \in {"recover", "retry"} /\ m.worker = "live" /\ ~m.ack
    /\ m' = [m EXCEPT !.phase = "send", !.decision = TRUE,
              !.checkpoint = IF m.replyLost THEN @ ELSE m.packed,
              !.packedRequired = @ \/ m.packed # "absent"]

RefuseDiscard ==
    /\ m.phase = "send" /\ m.worker = "live" /\ m.refusals < 2
    /\ m' = [m EXCEPT !.phase = "retry", !.refusals = @ + 1,
              !.checkpoint = IF m.replyLost THEN @ ELSE "none"]

PeerSave ==
    /\ m.phase \in {"send", "retry"} /\ m.worker = "live"
    /\ m.packed \in {"original", "absent"}
    /\ m' = [m EXCEPT !.packed = "peer"]

SendDiscard ==
    /\ m.phase = "send" /\ m.worker = "live"
    /\ \E reply \in {"ack", "lost"}, accepted \in BOOLEAN:
        /\ (reply = "ack" => accepted)
        /\ m' = [m EXCEPT !.worker = IF accepted THEN "draining" ELSE @,
                 !.ack = reply = "ack",
                 !.replyLost = @ \/ reply = "lost",
                 !.ambiguousGeneration = IF reply = "lost" /\ ~m.replyLost THEN m.packed ELSE @,
                 !.phase = IF reply = "lost" THEN "discovery" ELSE "wait_release"]

OpenRecovery ==
    /\ m.phase = "recover" /\ (m.worker = "released" \/ m.ack)
    /\ m' = [m EXCEPT !.phase = "wait_release"]

RewriteCheckpoint ==
    /\ m.phase # "returned" /\ m.worker = "released" /\ m.packed # "changed"
    /\ \E packed \in {"changed", "absent"}:
        /\ packed # m.packed
        /\ m' = [m EXCEPT !.packed = packed]

RequiredFilesRemain == ~m.components /\ (~m.packedRequired \/ m.packed # "absent")

(* This evidence uses observations available to a recovering caller. It
   establishes a completion obligation before a stopped record exists. *)
RetirementVerified ==
    LET proof == DiscardProven(m.ack, m.packed # "absent", m.replyLost /\ m.packed = m.checkpoint)
    IN VerifiedRetirement(m.worker = "released", ~m.components, m.packedRequired, m.packed # "absent", proof)

DiscardProofAccepted ==
    m.ack \/ (m.replyLost /\ m.checkpoint \in {"original", "peer"} /\ m.packed = m.checkpoint)

InterruptPublication ==
    /\ m.phase = "wait_release" /\ m.worker = "released" /\ ~m.publicationInterrupted
    /\ RequiredFilesRemain /\ DiscardProofAccepted
    /\ m' = [m EXCEPT !.phase = "discovery", !.publicationInterrupted = TRUE]

VerifyLegacy ==
    /\ m.phase = "wait_release" /\ m.worker = "released"
    /\ LET valid == RequiredFilesRemain /\ DiscardProofAccepted
       IN m' = [m EXCEPT !.phase = "returned",
                !.state = IF valid THEN "stopped" ELSE @,
                !.result = IF valid /\ m.discardRequested THEN "ok" ELSE "error"]

Next == WorkerLeaves \/ ChooseClose \/ SnapshotBeforeSend \/ RefuseDiscard \/ PeerSave
        \/ SendDiscard \/ OpenRecovery \/ RewriteCheckpoint \/ InterruptPublication \/ VerifyLegacy
Spec == Init /\ [][Next]_m
ProgressSpec == Spec /\ WF_m(ChooseClose) /\ WF_m(OpenRecovery) /\ WF_m(VerifyLegacy)

ClaimsRequireCleanDatabase ==
    m.result \in {"ok", "no_sessions"} => ~m.components
DiscardProofRequired ==
    m.state = "stopped" => RetirementVerified
DiscardSuccessRequiresRequest ==
    m.result = "ok" => m.discardRequested
AutoListsUnconfirmedDiscard ==
    (m.request = "automatic" /\ (m.checkpoint # "none" \/ m.decision)) => m.result # "no_sessions"

VerifiedRetirementCompletes ==
    (m.phase = "returned" /\ RetirementVerified) =>
        /\ m.state = "stopped"
        /\ m.result = IF m.discardRequested THEN "ok" ELSE "error"

VerifiedRetirementEventuallySettles ==
    (RetirementVerified /\ m.phase \in {"discovery", "recover", "wait_release"})
        ~> (m.state = "stopped" \/ ~RetirementVerified)

(* An absent file supplies no fingerprint. Two absent observations can
   hide a peer checkpoint that appeared and disappeared between them. *)
LostReplyPreservesSendGeneration ==
    (m.state = "stopped" /\ ~m.ack) => m.packed = m.ambiguousGeneration
=============================================================================
