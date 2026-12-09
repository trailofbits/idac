--------------------------- MODULE HostedLifecycle ---------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS AllowOwnerLoss, AdmissionClients, ConfirmOwnerAfterPublication
VARIABLE h

(* Sources: src/idac/host.py (HostedCommand, run_host, _OwnedWorker,
   recover_unregistered_host, _recover_shutdown, stop_host, _serve).
   Competing admission clients reserve command.lock before observing the
   owner or host state. Owner loss can occur between any two observations
   or publications. Competing closes share one immutable accepted intent
   and a waiter with an independent intent. *)
AdmissionStages == {"locked", "probed", "ready_seen", "busy_seen", "published", "restoring_ready"}
LockHolders == {c \in AdmissionClients: h.clients[c] \in AdmissionStages \cup {"admitted"}}
CommandLockFree == LockHolders = {} /\ ~(h.owner /\ h.phase = "starting" /\ h.notice)

Init == h = [phase |-> "starting", registered |-> FALSE, notice |-> FALSE,
             owner |-> TRUE, worker |-> "absent",
             clients |-> [c \in AdmissionClients |-> "waiting"],
             accepted |-> "none", request |-> "none", result |-> "pending",
             packed |-> "old", saveAck |-> FALSE, retired |-> "none",
             shutdownError |-> FALSE, provider |-> "none", cleanup |-> FALSE,
             saveCalls |-> 0, admissionWhileDead |-> FALSE, unsafeSave |-> FALSE,
             recoveredRegistration |-> FALSE]

Launch ==
    /\ h.phase = "starting" /\ h.owner /\ h.worker = "absent"
    /\ h' = [h EXCEPT !.worker = "live"]

Register ==
    /\ h.phase = "starting" /\ h.owner /\ h.worker = "live" /\ ~h.registered
    /\ h' = [h EXCEPT !.registered = TRUE]

NotifyReady ==
    /\ h.phase = "starting" /\ h.owner /\ h.registered /\ ~h.notice /\ CommandLockFree
    /\ h' = [h EXCEPT !.notice = TRUE]

PublishReady ==
    /\ h.phase = "starting" /\ h.owner /\ h.notice /\ LockHolders = {}
    /\ h' = [h EXCEPT !.phase = "ready"]

LoseOwner ==
    /\ AllowOwnerLoss /\ h.owner /\ h.worker # "absent" /\ h.phase # "stopped"
    /\ h' = [h EXCEPT !.owner = FALSE]

ReserveCommand(c) ==
    /\ h.clients[c] = "waiting" /\ h.registered /\ CommandLockFree
    /\ h' = [h EXCEPT !.clients[c] = "locked"]

ProbeOwner(c) ==
    /\ h.clients[c] = "locked"
    /\ h' = [h EXCEPT !.clients[c] = IF h.owner THEN "probed" ELSE "rejected"]

ReadHostState(c) ==
    /\ h.clients[c] = "probed"
    /\ h' = [h EXCEPT !.clients[c] = CASE h.phase = "ready" -> "ready_seen"
                                       [] h.phase = "busy" -> "busy_seen"
                                       [] OTHER -> "rejected"]

PublishAbandoned(c) ==
    /\ h.clients[c] = "busy_seen"
    /\ h' = [h EXCEPT !.phase = "recovery_required", !.clients[c] = "rejected"]

PublishBusy(c) ==
    /\ h.clients[c] = "ready_seen"
    /\ h' = [h EXCEPT !.phase = "busy", !.clients[c] = "published"]

CommitAdmission(c) ==
    /\ h.clients[c] = "published"
    /\ LET allowed == h.owner \/ ~ConfirmOwnerAfterPublication
       IN h' = [h EXCEPT !.clients[c] = IF allowed THEN "admitted" ELSE "rejected",
                         !.admissionWhileDead = @ \/ (allowed /\ ~h.owner)]

FailCommitProbe(c) ==
    /\ ConfirmOwnerAfterPublication /\ h.clients[c] = "published"
    /\ h' = [h EXCEPT !.clients[c] = "restoring_ready"]

RestoreReady(c) ==
    /\ h.clients[c] = "restoring_ready"
    /\ h' = [h EXCEPT !.phase = "ready", !.clients[c] = "rejected"]

AbandonAdmission(c) ==
    /\ h.clients[c] \in AdmissionStages
    /\ h' = [h EXCEPT !.clients[c] = "rejected"]

AdmissionStep(c) ==
    ProbeOwner(c) \/ ReadHostState(c) \/ PublishAbandoned(c) \/ PublishBusy(c)
    \/ CommitAdmission(c) \/ FailCommitProbe(c) \/ RestoreReady(c) \/ AbandonAdmission(c)

Finish(c) ==
    /\ h.phase = "busy" /\ h.clients[c] = "admitted"
    /\ \E end \in {"ready", "recovery_required", "busy"}:
         h' = [h EXCEPT !.phase = end, !.clients[c] = "finished"]

ClientStep == \E c \in AdmissionClients: ReserveCommand(c) \/ AdmissionStep(c) \/ Finish(c)

ObserveAbandoned ==
    /\ h.phase = "busy" /\ CommandLockFree /\ h.owner
    /\ h' = [h EXCEPT !.phase = "recovery_required"]

(* Owner signal and idle timeout use the same retirement decision. *)
SignalOrIdle ==
    /\ h.phase \in {"ready", "recovery_required"} /\ h.owner /\ CommandLockFree
    /\ h' = [h EXCEPT !.phase = "stopping",
              !.accepted = IF h.phase = "ready" THEN "save" ELSE "discard"]

(* A different close caller acquired the lock first; use its accepted
   intent while the modeled caller later observes the same retirement. *)
OtherCaller ==
    /\ h.owner /\ h.phase \in {"ready", "recovery_required", "busy"} /\ CommandLockFree
    /\ \E intent \in IF h.phase = "ready" THEN {"save", "discard"} ELSE {"discard"}:
        h' = [h EXCEPT !.phase = "stopping", !.accepted = intent]

(* A close caller can record an intent when the owner lives, or
   join one already in progress. The post-stop caller reads the same record. *)
RequestClose ==
    /\ h.worker # "absent" /\ h.request = "none" /\ CommandLockFree
    /\ \E intent \in {"save", "discard"}:
         LET propose == h.owner /\ h.phase \in {"ready", "busy", "recovery_required"}
                        /\ (intent = "discard" \/ h.phase = "ready")
             orphan == ~h.owner /\ ~h.registered /\ h.worker = "live" /\ intent = "discard"
             rejected == (~h.registered /\ ~orphan) \/ (h.owner /\ h.phase = "starting")
                         \/ (h.owner /\ h.phase \in {"busy", "recovery_required"} /\ intent = "save")
         IN h' = [h EXCEPT !.request = intent,
                    !.phase = IF propose /\ ~rejected THEN "stopping" ELSE @,
                    !.accepted = IF propose /\ ~rejected THEN intent ELSE @,
                    !.result = IF rejected THEN "error" ELSE @]

(* Exact READY discovery, worker identity, and both locks were verified.
   Under those conditions the recovery writes the failed host state and
   registration before submitting normal orphan retirement. *)
RegisterOrphan ==
    /\ ~h.owner /\ ~h.registered /\ h.worker = "live"
    /\ h.request = "discard" /\ h.result = "pending" /\ CommandLockFree
    /\ h' = [h EXCEPT !.registered = TRUE, !.recoveredRegistration = TRUE]

(* Separate the actual save, reply or its loss, and publication. *)
SaveEffect ==
    /\ h.owner /\ h.phase = "stopping" /\ h.accepted = "save" /\ h.worker = "live"
    /\ ~h.saveAck /\ h.provider = "none"
    /\ h' = [h EXCEPT !.packed = "new", !.provider = "save_effect",
              !.saveCalls = @ + 1,
              !.unsafeSave = h.accepted # "save" \/ h.cleanup]

ReplyToSave ==
    /\ h.provider = "save_effect" /\ h.owner
    /\ \E reply \in {"ack", "lost"}:
         h' = [h EXCEPT !.provider = IF reply = "ack" THEN "save_reply" ELSE "none",
                  !.phase = IF reply = "lost" THEN "recovery_required" ELSE @,
                  !.shutdownError = reply = "lost"]

PublishSave ==
    /\ h.provider = "save_reply" /\ h.owner
    /\ h' = [h EXCEPT !.saveAck = TRUE, !.provider = "none"]

(* Orphan close either re-verifies a previously
   acknowledged retirement or obtains authority to issue discard. *)
Recover ==
    /\ ~h.owner /\ h.registered /\ CommandLockFree /\ h.request # "none"
    /\ h.result = "pending" /\ h.phase # "stopped" /\ ~h.cleanup
    /\ LET permitted == h.retired # "none" \/ h.request = "discard"
                         \/ h.saveAck \/ (h.phase = "stopping" /\ h.accepted = "discard")
           reachable == h.retired # "none" \/ h.worker = "live"
       IN h' = [h EXCEPT !.cleanup = permitted /\ reachable,
                 !.phase = IF permitted /\ reachable /\ h.retired = "none" THEN "stopping" ELSE @,
                 !.accepted = IF permitted /\ reachable /\ h.retired = "none" THEN "discard" ELSE @,
                 !.provider = IF permitted /\ reachable /\ h.retired = "none" THEN "none" ELSE @,
                 !.result = IF ~permitted \/ ~reachable THEN "error" ELSE @]

(* The owner or authorized recovery asks the worker to
   shutdown without saving. The already-confirmed save is separate. *)
DiscardEffect ==
    /\ (h.owner \/ h.cleanup) /\ h.phase = "stopping" /\ h.worker = "live"
    /\ h.accepted # "none" /\ (h.accepted = "discard" \/ h.saveAck)
    /\ h.provider = "none" /\ h.retired = "none"
    /\ h' = [h EXCEPT !.worker = "draining", !.provider = "discard_effect"]

ReplyToDiscard ==
    /\ (h.owner \/ h.cleanup) /\ h.provider = "discard_effect"
    /\ \E reply \in {"discard_reply", "discard_reply_lost"}:
         h' = [h EXCEPT !.provider = reply]

WorkerRelease ==
    /\ h.worker = "draining"
    /\ h' = [h EXCEPT !.worker = "released"]

(* request_worker_discard can infer a lost discard reply after release
   only with an unchanged packed checkpoint. This model includes no
   competing writer during that verification; see NexusLifecycle. *)
PublishRetirement ==
    /\ (h.owner \/ h.cleanup) /\ h.retired = "none"
    /\ (h.provider = "discard_reply" \/ (h.provider = "discard_reply_lost" /\ h.worker = "released"))
    /\ h' = [h EXCEPT !.retired = IF h.saveAck THEN "saved" ELSE "discarded",
             !.provider = "none"]

ObserveRelease ==
    /\ (h.owner \/ h.cleanup) /\ h.retired # "none" /\ h.worker = "released"
    /\ h.phase # "stopped"
    /\ h' = [h EXCEPT !.phase = "stopped"]

(* _stopped_result checks the observed save/discard outcome and any
   saved-close error before responding to a caller. *)
RespondClose ==
    /\ h.phase = "stopped" /\ h.request # "none" /\ h.result = "pending"
    /\ h' = [h EXCEPT !.result =
              IF h.request = "save" /\ (h.shutdownError \/ h.retired # "saved") THEN "error" ELSE "ok"]

(* Waiting can expire with the accepted decision intact. A
   fresh observer can retry after the owner has made further progress. *)
WaiterTimeout ==
    /\ h.request # "none" /\ h.result = "pending" /\ h.phase # "stopped"
    /\ h' = [h EXCEPT !.result = "timeout", !.cleanup = FALSE]

NewWaiter ==
    /\ h.result = "timeout" /\ h.worker # "absent"
    /\ h' = [h EXCEPT !.result = "pending", !.request = "none"]

Next ==
    Launch \/ Register \/ NotifyReady \/ PublishReady \/ LoseOwner \/ ClientStep
    \/ ObserveAbandoned \/ SignalOrIdle \/ OtherCaller \/ RequestClose \/ SaveEffect
    \/ ReplyToSave \/ PublishSave \/ RegisterOrphan \/ Recover \/ DiscardEffect \/ ReplyToDiscard
    \/ WorkerRelease \/ PublishRetirement \/ ObserveRelease \/ RespondClose \/ WaiterTimeout \/ NewWaiter
Spec == Init /\ [][Next]_h
ProgressSpec == Spec /\ WF_h(SaveEffect) /\ WF_h(ReplyToSave)
                    /\ WF_h(PublishSave) /\ WF_h(DiscardEffect)
                    /\ WF_h(ReplyToDiscard) /\ WF_h(WorkerRelease)
                    /\ WF_h(PublishRetirement) /\ WF_h(ObserveRelease)
                    /\ WF_h(RegisterOrphan) /\ WF_h(WaiterTimeout)
                    /\ \A c \in AdmissionClients: WF_h(AdmissionStep(c))
AcceptedRetirementProgress ==
    (h.owner /\ h.phase = "stopping") ~>
        (h.phase = "stopped" \/ h.phase = "recovery_required" \/ ~h.owner)

(* Shared-host contracts in the targets-and-backends skill reference. *)
SavedClose ==
    (h.result = "ok" /\ h.request = "save") => h.retired = "saved"
ReleaseBeforeSuccess ==
    h.result = "ok" => h.phase = "stopped" /\ h.worker = "released"
AckMatchesDisk ==
    h.retired = "saved" => h.packed = "new" /\ h.saveAck
SerializedAdmission ==
    Cardinality(LockHolders) <= 1
    /\ (\A c \in AdmissionClients:
          h.clients[c] \in {"published", "restoring_ready", "admitted"} => h.phase = "busy")
NoAdmissionWithoutOwner ==
    ~h.admissionWhileDead
AdmissionSettles ==
    \A c \in AdmissionClients:
      (h.clients[c] \in AdmissionStages) ~> (h.clients[c] \notin AdmissionStages)
NoUnauthorizedSave ==
    ~h.unsafeSave
SaveAtMostOnce ==
    h.saveCalls <= 1
RecoveredRegistrationIsAuthorized ==
    h.recoveredRegistration => h.registered /\ ~h.owner /\ ~h.notice
OrphanDiscardCanRegister ==
    (~h.owner /\ ~h.registered /\ h.worker = "live" /\ h.request = "discard"
     /\ h.result = "pending" /\ CommandLockFree) => ENABLED RegisterOrphan
OrphanDiscardProgress ==
    (~h.owner /\ ~h.registered /\ h.worker = "live" /\ h.request = "discard"
     /\ h.result = "pending") ~> (h.registered \/ h.result = "timeout")
=============================================================================
