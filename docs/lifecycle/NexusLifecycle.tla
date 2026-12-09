---------------------------- MODULE NexusLifecycle ---------------------------
EXTENDS Naturals

CONSTANT Backend
VARIABLE n

(* remote_ops.py applies and restores edits. nexus.py observes the reply
   and owns checkpointing and release. "prior" represents an acknowledged
   checkpoint from before this request. *)
Init == n = [phase |-> "initial", reserved |-> FALSE, connected |-> FALSE,
             handle |-> FALSE, closed |-> FALSE, signal |-> FALSE,
             mode |-> "none", evidence |-> "none", reply |-> "none", live |-> "prior", packed |-> "prior",
             operationStatus |-> "none", restore |-> "none",
             uncertain |-> FALSE, dirty |-> FALSE, retired |-> FALSE,
             discard |-> "none", discardUnconfirmed |-> FALSE, providerSaved |-> FALSE,
             terminal |-> FALSE, persistence |-> "none",
             triedNext |-> FALSE, nextAdmitted |-> FALSE,
             reportedExit |-> FALSE, state |-> "ready", checkpointCalls |-> 0]

Reserve ==
    /\ n.phase = "initial" /\ Backend = "hosted"
    /\ n' = [n EXCEPT !.phase = "opening", !.reserved = TRUE, !.state = "busy"]

StartStandalone ==
    /\ n.phase = "initial" /\ Backend # "hosted"
    /\ n' = [n EXCEPT !.phase = "opening"]

Attach ==
    /\ n.phase = "opening"
    /\ \E reply \in {"ok", "error"}:
         n' = [n EXCEPT !.phase = IF reply = "ok" THEN "attached_local" ELSE "entry_failed",
               !.connected = reply = "ok",
               !.reserved = IF reply = "error" THEN FALSE ELSE @,
               !.state = IF reply = "error" THEN "ready" ELSE @]

(* _open_handle installs custody inside defer_sigint, while _get_handle
   already has its exception handler in place. *)
PublishCustody ==
    /\ n.phase = "attached_local"
    /\ n' = [n EXCEPT !.handle = TRUE, !.phase = "probe"]

InterruptCustody ==
    /\ n.phase = "attached_local"
    /\ n' = [n EXCEPT !.phase = "initialize_cleanup", !.handle = TRUE, !.signal = TRUE]

Probe ==
    /\ n.phase = "probe"
    /\ \E reply \in {"ok", "error"}:
         n' = [n EXCEPT !.phase = IF reply = "ok" THEN "analysis" ELSE "initialize_cleanup",
               !.reply = reply]

Analyze ==
    /\ n.phase = "analysis"
    /\ \E reply \in {"ok", "error"}:
         n' = [n EXCEPT !.phase = IF reply = "ok" THEN "ready" ELSE "initialize_cleanup",
               !.reply = reply, !.uncertain = reply = "error"]

InitializeCleanup ==
    /\ n.phase = "initialize_cleanup"
    /\ \E interrupt \in BOOLEAN:
         n' = [n EXCEPT !.phase = "entry_failed", !.handle = FALSE, !.connected = FALSE,
               !.signal = n.signal \/ interrupt,
               !.reserved = FALSE, !.state = IF n.uncertain /\ Backend = "hosted"
                                            THEN "recovery_required" ELSE "ready"]

BeginRequest ==
    /\ n.phase = "ready" /\ ~n.terminal
    /\ n.mode = "none"
    /\ \E mode \in {"read", "atomic_write", "opaque_write", "preview", "explicit_save"}:
       n' = [n EXCEPT !.mode = mode, !.phase = "request"]

IsWrite == n.mode \in {"atomic_write", "opaque_write"}

ApplyRequest ==
    /\ n.phase = "request"
    /\ \E outcome \in {"ok", "settled_error"}, effect \in BOOLEAN:
        LET preview == n.mode = "preview"
            atomic == n.mode = "atomic_write"
            restore == effect /\ (preview \/ (atomic /\ outcome # "ok"))
        IN n' = [n EXCEPT !.phase = IF restore THEN "restore" ELSE "observe_reply",
                !.operationStatus = outcome,
                !.live = CASE effect /\ preview -> "preview_edit"
                            [] effect /\ atomic -> IF restore THEN "partial_edit" ELSE "committed_edit"
                            [] effect /\ n.mode = "opaque_write" -> "opaque_edit"
                            [] OTHER -> @,
                !.packed = IF n.mode = "explicit_save" /\ (effect \/ outcome = "ok")
                           THEN n.live ELSE @]

Restore ==
    /\ n.phase = "restore"
    /\ \E restored \in BOOLEAN:
        n' = [n EXCEPT !.phase = "observe_reply",
              !.restore = IF restored THEN "ok" ELSE "failed",
              !.live = IF restored THEN "prior" ELSE @,
              !.operationStatus = IF restored THEN @ ELSE "settled_error"]

(* Evidence describes what reached the client, independently of the client's
   interpretation. A structured invalid_result error says serialization
   failed, and cannot carry the result or restoration receipt. *)
UnusableReplyEvidence ==
    {"transport_failure", "disconnected", "invalid_http", "invalid_json",
     "invalid_rpc_envelope", "invalid_operation_result", "worker_could_not_encode_result", "worker_internal_failure",
     "client_receive_failure", "interrupt"}

ClassifyReply(evidence) ==
    CASE evidence = "interrupt" -> "interrupt"
      [] evidence = "delivered" -> IF n.restore = "failed" THEN "restore_failed" ELSE n.operationStatus
      [] OTHER -> "uncertain_reply"

ReceiveReply ==
    /\ n.phase = "observe_reply"
    /\ \E evidence \in {"delivered"} \cup UnusableReplyEvidence:
        n' = [n EXCEPT !.phase = "classify_reply", !.evidence = evidence]

ObserveReply ==
    /\ n.phase = "classify_reply"
    /\ LET reply == ClassifyReply(n.evidence)
           uncertain == (n.mode \in {"preview", "explicit_save"} /\ reply # "ok")
                         \/ (IsWrite /\ reply \in {"uncertain_reply", "interrupt"})
                         \/ reply = "restore_failed"
       IN n' = [n EXCEPT !.phase = "after_request", !.reply = reply,
                !.signal = reply = "interrupt", !.uncertain = uncertain,
                !.dirty = IsWrite /\ ~uncertain,
                !.terminal = uncertain \/ reply = "interrupt"]

(* Only the admission boundary of a second request is modeled. It shares
   the checkpoint action with close. *)
TryNextRequest ==
    /\ n.phase = "after_request" /\ ~n.terminal /\ ~n.triedNext
    /\ LET checkpoint == n.dirty /\ Backend # "gui"
       IN n' = [n EXCEPT !.triedNext = TRUE, !.nextAdmitted = ~checkpoint,
                !.phase = IF checkpoint THEN "checkpoint_before_request" ELSE @]

InitiateClose ==
    /\ n.phase \in {"ready", "after_request", "entry_failed"}
    /\ n' = [n EXCEPT !.phase = "close_start"]

(* close: the finally region owns the original handle and reservation
   before setting the idempotence marker. *)
MarkClosing ==
    /\ n.phase = "close_start"
    /\ n' = [n EXCEPT !.phase = "closing", !.closed = TRUE]

InterruptMarkedClose ==
    /\ n.phase = "closing" /\ n.handle
    /\ LET uncertain == n.uncertain \/ (n.dirty /\ Backend # "gui")
       IN n' = [n EXCEPT !.phase = IF uncertain /\ Backend = "headless" THEN "discard" ELSE "release",
                !.handle = FALSE, !.signal = TRUE, !.uncertain = uncertain]

TakeHandle ==
    /\ n.phase = "closing"
    /\ n' = [n EXCEPT !.phase = IF n.handle THEN "finalize" ELSE "returned",
              !.handle = FALSE, !.reportedExit = ~n.handle]

(* _finalize and _discard_headless_handle. Hosted uncertainty releases its short lease and records
   recovery_required. The discard protocol is checked separately. Here its
   result determines what can happen after session finalization. *)
FinalizeWithoutCheckpoint ==
    /\ n.phase = "finalize"
    /\ (~n.dirty \/ Backend = "gui")
    /\ n' = [n EXCEPT !.phase = IF n.uncertain /\ Backend = "headless" THEN "discard" ELSE "release"]

Checkpoint ==
    /\ n.phase \in {"finalize", "checkpoint_before_request"}
    /\ n.dirty /\ Backend # "gui"
    /\ \E reply \in {"ok", "lost"}, saved \in BOOLEAN:
        LET closing == n.phase = "finalize"
            uncertain == reply = "lost"
        IN /\ (reply = "ok" => saved)
           /\ n' = [n EXCEPT !.phase =
                        IF ~closing THEN "after_request"
                        ELSE IF uncertain /\ Backend = "headless" THEN "discard" ELSE "release",
                    !.packed = IF saved THEN n.live ELSE @,
                    !.checkpointCalls = @ + 1, !.dirty = FALSE,
                    !.persistence = IF uncertain THEN "unconfirmed" ELSE "confirmed",
                    !.nextAdmitted = @ \/ (~closing /\ ~uncertain),
                    !.uncertain = uncertain, !.terminal = @ \/ uncertain]

SettleDiscard ==
    /\ n.phase = "discard"
    /\ \E outcome \in {"confirmed", "unconfirmed_released", "unconfirmed_live"}:
        n' = [n EXCEPT !.phase = "release", !.discard = outcome,
              !.retired = outcome # "unconfirmed_live"]

Release ==
    /\ n.phase = "release"
    /\ \E duringCleanup \in BOOLEAN:
         n' = [n EXCEPT !.phase = "returned", !.connected = FALSE, !.reserved = FALSE,
               !.signal = n.signal \/ duringCleanup,
               !.discardUnconfirmed = n.discard \in {"unconfirmed_released", "unconfirmed_live"},
               !.state = IF n.uncertain /\ Backend = "hosted"
                         THEN "recovery_required" ELSE "ready", !.reportedExit = TRUE]

(* Provider keepalive can expire after idac releases its lease. It can
   save the live database when discard failed and the worker survived. *)
ProviderIdleRetirement ==
    /\ n.reportedExit /\ n.discard = "unconfirmed_live" /\ ~n.retired
    /\ \E saved \in BOOLEAN:
        n' = [n EXCEPT !.retired = TRUE, !.providerSaved = saved,
              !.packed = IF saved THEN n.live ELSE @]

Next ==
    Reserve \/ StartStandalone \/ Attach \/ PublishCustody \/ InterruptCustody
    \/ Probe \/ Analyze \/ InitializeCleanup \/ BeginRequest \/ ApplyRequest \/ Restore \/ ReceiveReply \/ ObserveReply
    \/ TryNextRequest \/ InitiateClose \/ MarkClosing \/ InterruptMarkedClose \/ TakeHandle
    \/ FinalizeWithoutCheckpoint \/ Checkpoint \/ SettleDiscard \/ Release \/ ProviderIdleRetirement
Spec == Init /\ [][Next]_n

(* An in-process caller can catch the cancellation. The process and its
   flock descriptors still exist when returned is reached. *)
NoAbandonedCustody ==
    n.reportedExit => ~n.connected /\ ~n.reserved
(* Key these properties to the available evidence so a wrong classification
   cannot make a bad execution exempt from the invariant. *)
UnconfirmedMutation == IsWrite /\ n.evidence \in UnusableReplyEvidence

UnconfirmedMutationNotCheckpointed ==
    UnconfirmedMutation => n.checkpointCalls = 0

UnconfirmedMutationBlocksRequests ==
    UnconfirmedMutation => ~n.nextAdmitted

UnconfirmedMutationRequiresRecovery ==
    (UnconfirmedMutation /\ n.reportedExit) =>
        CASE Backend = "hosted" -> n.state = "recovery_required"
          [] Backend = "headless" -> n.discard = "confirmed" \/ n.discardUnconfirmed
          [] OTHER -> TRUE

SettledMutationFailureRemainsUsable ==
    (IsWrite /\ n.phase = "after_request" /\ ~n.triedNext /\ n.evidence = "delivered"
     /\ n.operationStatus = "settled_error" /\ n.restore # "failed") => ~n.terminal

GUIExplicitSaveOnly ==
    Backend = "gui" => n.checkpointCalls = 0
HostedRecoveryBlocksAdmission ==
    (n.reportedExit /\ Backend = "hosted" /\ n.uncertain /\ ~n.connected) =>
        n.state = "recovery_required"

(* Use the database effect and restoration outcome directly. A client's
   dirty flag and the presence of a reply cannot establish a safe edit. *)
CheckpointContainsOnlyPermittedEffects ==
    ~n.providerSaved =>
        /\ n.packed \notin {"partial_edit", "preview_edit"}
        /\ (n.restore = "failed" => n.packed = "prior")

FailedRestoreRequiresRecovery ==
    (n.restore = "failed") =>
        /\ ~n.nextAdmitted
        /\ (n.reportedExit => CASE Backend = "hosted" -> n.state = "recovery_required"
                                  [] Backend = "headless" -> n.discard = "confirmed" \/ n.discardUnconfirmed
                                  [] OTHER -> TRUE)

UnconfirmedDiscardIsReported ==
    (n.reportedExit /\ n.discard \in {"unconfirmed_released", "unconfirmed_live"}) => n.discardUnconfirmed

ProviderSaveRequiresUnconfirmedDiscard ==
    n.providerSaved => n.reportedExit /\ n.discardUnconfirmed /\ n.discard = "unconfirmed_live"

ConfirmedDiscardPreventsProviderSave ==
    n.discard = "confirmed" => n.retired /\ ~n.providerSaved

=============================================================================
