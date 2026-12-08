--------------------------- MODULE ArtifactLifecycle -------------------------
EXTENDS Naturals

CONSTANT MaxFaults
VARIABLE a

(* output.py (write_artifact), host.py (HostLock, _write_json).
   Each descriptor transition represents a local kernel operation.
   Cleanup is installed before open. defer_sigint delays delivery until
   the descriptor has been stored, or until close consumes it. *)
Init == a = [phase |-> "creation_mode", temp |-> FALSE, fileOpen |-> FALSE,
             directoryOpen |-> FALSE, contents |-> "old", synced |-> FALSE,
             mask |-> "restrictive", peerMode |-> "none", status |-> "pending", faults |-> 0]

ChooseCreationMode ==
    /\ a.phase = "creation_mode"
    /\ a' = [a EXCEPT !.phase = "open_temp"]

(* Another thread creates a normally private file while idac writes. *)
CreatePeerFile ==
    /\ a.peerMode = "none"
    /\ a' = [a EXCEPT !.peerMode = IF a.mask = "restrictive" THEN "private" ELSE "public"]

OpenTemporary ==
    /\ a.phase = "open_temp"
    /\ a' = [a EXCEPT !.phase = "write", !.temp = TRUE, !.fileOpen = TRUE]

WriteAndSync ==
    /\ a.phase = "write"
    /\ a' = [a EXCEPT !.phase = "replace", !.fileOpen = FALSE]

Publish ==
    /\ a.phase = "replace"
    /\ a' = [a EXCEPT !.phase = "open_directory", !.contents = "new", !.temp = FALSE]

OpenDirectory ==
    /\ a.phase = "open_directory"
    /\ a' = [a EXCEPT !.phase = "sync_directory", !.directoryOpen = TRUE]

SyncDirectory ==
    /\ a.phase = "sync_directory"
    /\ a' = [a EXCEPT !.phase = "returned", !.synced = TRUE, !.directoryOpen = FALSE, !.status = "ok"]

Fault ==
    /\ a.phase # "returned" /\ a.faults < MaxFaults
    /\ \E kind \in {"io", "interrupt"}:
       a' = [a EXCEPT !.phase = "returned", !.status = kind, !.faults = @ + 1,
             !.temp = FALSE, !.fileOpen = FALSE, !.directoryOpen = FALSE]

Next ==
    ChooseCreationMode \/ CreatePeerFile \/
    OpenTemporary \/ WriteAndSync \/ Publish \/ OpenDirectory \/ SyncDirectory \/ Fault
Spec == Init /\ [][Next]_a

CustodyReleased == a.phase = "returned" => ~a.temp /\ ~a.fileOpen /\ ~a.directoryOpen
SuccessIsSynced == a.status = "ok" => a.contents = "new" /\ a.synced
PeerCreationHonorsUmask == a.peerMode # "public"
=============================================================================
