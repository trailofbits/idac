--------------------------- MODULE StartupRecovery --------------------------
EXTENDS FiniteSets
CONSTANTS Callers, RecheckRegistration
VARIABLE r

(* src/idac/cli/commands/database.py (_close) and src/idac/host.py
   (recover_unregistered_host, stop_host, _recover_shutdown).
   A caller can be delayed after its initial lookup, after READY discovery,
   or before releasing its probe lease. A different caller can publish the
   registration and shut down the worker in the meantime. *)

ASSUME IsFiniteSet(Callers) /\ Callers # {}

StaleReasons == {"stale_discovery", "stale_attach", "stale_identity"}

Init ==
    \E owner, eligible, valid \in BOOLEAN:
        r = [clients |-> [c \in Callers |-> "lookup"], probes |-> {},
             lock |-> "none", owner |-> owner, eligible |-> eligible, valid |-> valid,
             registered |-> FALSE, recovered |-> FALSE, hostReady |-> FALSE,
             worker |-> "ready", receipt |-> FALSE, identityFault |-> FALSE,
             missedRegistration |-> {}]

OwnerRegister ==
    /\ r.owner /\ r.eligible /\ r.valid /\ ~r.registered
    /\ r' = [r EXCEPT !.registered = TRUE]

OwnerReady ==
    /\ r.owner /\ r.registered /\ ~r.hostReady /\ r.lock = "none"
    /\ r' = [r EXCEPT !.hostReady = TRUE]

LoseOwner ==
    /\ r.owner
    /\ r' = [r EXCEPT !.owner = FALSE]

Lookup(c) ==
    /\ r.clients[c] = "lookup"
    /\ r' = [r EXCEPT !.clients[c] = IF r.registered THEN "close" ELSE "discover"]

Discover(c) ==
    /\ r.clients[c] = "discover"
    /\ r' = [r EXCEPT !.clients[c] =
        IF r.worker = "ready" /\ r.eligible THEN "attach" ELSE "stale_discovery"]

Attach(c) ==
    /\ r.clients[c] = "attach"
    /\ IF r.worker = "ready"
       THEN r' = [r EXCEPT !.clients[c] = "probe", !.probes = @ \cup {c}]
       ELSE r' = [r EXCEPT !.clients[c] = "stale_attach"]

ProbeRelease(c) ==
    /\ c \in r.probes
    /\ \E lostReply \in BOOLEAN:
          r' = [r EXCEPT !.clients[c] = IF r.valid /\ ~lostReply THEN "register" ELSE "stale_identity",
                         !.probes = @ \ {c}, !.identityFault = @ \/ lostReply]

ResolveStale(c) ==
    /\ r.clients[c] \in StaleReasons
    /\ LET usable == RecheckRegistration /\ r.registered
       IN r' = [r EXCEPT !.clients[c] = IF usable THEN "close" ELSE "error",
                         !.missedRegistration =
                            IF r.registered /\ ~usable
                            THEN @ \cup {<<r.clients[c], r.recovered, r.receipt>>}
                            ELSE @]

AcquireRegistrationLock(c) ==
    /\ r.clients[c] = "register" /\ r.lock = "none"
    /\ r' = [r EXCEPT !.clients[c] = "probe_owner", !.lock = c]

ProbeOwner(c) ==
    /\ r.clients[c] = "probe_owner" /\ r.lock = c
    /\ r' = [r EXCEPT !.clients[c] = IF r.owner THEN "owner_seen" ELSE "owner_absent"]

VerifyRegistration(c) ==
    /\ r.clients[c] \in {"owner_seen", "owner_absent"} /\ r.lock = c
    /\ IF r.registered \/ r.clients[c] = "owner_seen"
       THEN r' = [r EXCEPT !.clients[c] = IF r.registered THEN "close" ELSE "error", !.lock = "none"]
       ELSE r' = [r EXCEPT !.clients[c] = "publish"]

PublishRegistration(c) ==
    /\ r.clients[c] = "publish" /\ r.lock = c
    /\ r' = [r EXCEPT !.clients[c] = "close", !.registered = TRUE,
                      !.recovered = TRUE, !.lock = "none"]

StartClose(c) ==
    /\ r.clients[c] = "close" /\ r.lock = "none"
    /\ IF r.receipt
       THEN r' = [r EXCEPT !.clients[c] = "ok"]
       ELSE IF r.owner /\ ~r.hostReady
            THEN r' = [r EXCEPT !.clients[c] = "error"]
            ELSE r' = [r EXCEPT !.clients[c] = "retire", !.lock = c]

SendDiscard(c) ==
    /\ r.clients[c] = "retire" /\ r.lock = c
    /\ r.probes = {} /\ r.worker = "ready"
    /\ r' = [r EXCEPT !.clients[c] = "finish", !.worker = "draining"]

WorkerRelease ==
    /\ r.worker = "draining"
    /\ r' = [r EXCEPT !.worker = "released"]

PublishStopped(c) ==
    /\ r.clients[c] = "finish" /\ r.lock = c /\ r.worker = "released"
    /\ r' = [r EXCEPT !.clients[c] = "ok", !.receipt = TRUE, !.lock = "none"]

ClientStep(c) ==
    Lookup(c) \/ Discover(c) \/ Attach(c) \/ ProbeRelease(c) \/ ResolveStale(c)
    \/ AcquireRegistrationLock(c) \/ ProbeOwner(c) \/ VerifyRegistration(c) \/ PublishRegistration(c)
    \/ StartClose(c) \/ SendDiscard(c) \/ PublishStopped(c)

Next == OwnerRegister \/ OwnerReady \/ LoseOwner \/ WorkerRelease \/ (\E c \in Callers: ClientStep(c))
Spec == Init /\ [][Next]_r
ProgressSpec == Spec /\ WF_r(WorkerRelease) /\ (\A c \in Callers: WF_r(ClientStep(c)))

RegistrationRequiresAuthority == r.recovered => r.registered /\ ~r.owner /\ r.eligible /\ r.valid
ProbeDoesNotWaitForLock == \A c \in r.probes: ENABLED ProbeRelease(c)
ProbeLeasePreventsDiscard == r.probes # {} => r.worker = "ready"
CloseRequiresReceipt ==
    /\ (r.receipt => r.registered /\ r.worker = "released")
    /\ ((\E c \in Callers: r.clients[c] = "ok") => r.receipt)
PublishedRegistrationIsReusable == r.missedRegistration = {}
RecoveredReceiptSurvivesStaleDiscovery == <<"stale_discovery", TRUE, TRUE>> \notin r.missedRegistration
RegistrationSurvivesStaleAttach == \A miss \in r.missedRegistration: miss[1] # "stale_attach"
RegistrationSurvivesStaleIdentity == \A miss \in r.missedRegistration: miss[1] # "stale_identity"
AllCallersFinish == <> (\A c \in Callers: r.clients[c] \in {"ok", "error"})
AuthorizedRecoverySucceeds ==
    (~r.owner /\ r.eligible /\ r.valid) =>
        <> (r.identityFault \/ (r.worker = "released" /\ \A c \in Callers: r.clients[c] = "ok"))
=============================================================================
