--------------------------- MODULE HostLockLifecycle -------------------------
VARIABLE l

(* src/idac/host.py (HostLock.acquire and release, HostedCommand.finish).
   os.open and nonblocking flock are separate. The kernel owns the
   descriptor until close even if local ownership has just been cleared.
   SIGINT is deferred across the open and close ownership transfers. *)
Init == l = [phase |-> "opening", fd |-> FALSE, held |-> FALSE,
             owned |-> FALSE, interrupted |-> FALSE]

Open ==
    /\ l.phase = "opening"
    /\ \E interrupt \in BOOLEAN:
         l' = [l EXCEPT !.fd = TRUE, !.interrupted = interrupt,
              !.phase = IF interrupt THEN "cleanup" ELSE "flock"]

Flock ==
    /\ l.phase = "flock"
    /\ \E acquired, interrupt \in BOOLEAN:
         l' = [l EXCEPT !.held = acquired, !.owned = acquired,
               !.interrupted = interrupt,
               !.phase = IF acquired /\ ~interrupt THEN "caller" ELSE "cleanup"]

ExitCaller ==
    /\ l.phase = "caller"
    /\ \E interrupt \in BOOLEAN:
         l' = [l EXCEPT !.phase = "cleanup", !.interrupted = interrupt]

ClearOwnership ==
    /\ l.phase = "cleanup"
    /\ l' = [l EXCEPT !.phase = "closing", !.owned = FALSE]

ConsumeDescriptor ==
    /\ l.phase = "closing"
    /\ \E interrupt \in BOOLEAN:
         l' = [l EXCEPT !.phase = "returned", !.fd = FALSE, !.held = FALSE,
               !.interrupted = l.interrupted \/ interrupt]

Next == Open \/ Flock \/ ExitCaller \/ ClearOwnership \/ ConsumeDescriptor
Spec == Init /\ [][Next]_l
ProgressSpec == Spec /\ WF_l(Next)

ReleaseIsComplete == l.phase = "returned" => ~l.fd /\ ~l.held /\ ~l.owned
CallerOwnsKernelLock == l.phase = "caller" => l.fd /\ l.held /\ l.owned
EventuallyReleases == <> (l.phase = "returned")
=============================================================================
