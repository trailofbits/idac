--------------------------- MODULE CleanupLifecycle -------------------------
VARIABLE c

(* src/idac/errors.py (cleanup_after_error, combine_failures),
   host.py (HostedCommand.acquire, _serve), output.py (write_artifact).
   Two distinct exceptions are enough to exercise precedence and notes.
   A later cancellation takes precedence over an ordinary failure. *)
Init ==
    \E site \in {"artifact", "admission", "startup"}, primary \in {"io", "cancel"}:
         c = [site |-> site, phase |-> "cleanup", primary |-> primary, secondary |-> "none",
              result |-> "pending", diagnostics |-> {}]

Cleanup ==
    /\ c.phase = "cleanup"
    /\ \E secondary \in {"io", "cancel", "none"}:
         c' = [c EXCEPT !.phase = "returned", !.secondary = secondary,
               !.result = IF secondary = "cancel" /\ c.primary = "io" THEN "secondary" ELSE "primary",
               !.diagnostics = IF secondary = "none" THEN {"primary"} ELSE {"primary", "secondary"}]

Spec == Init /\ [][Cleanup]_c
ProgressSpec == Spec /\ WF_c(Cleanup)
EventuallyReports == <> (c.phase = "returned")

ArtifactCancellationSurvivesCleanup ==
    (c.phase = "returned" /\ c.site = "artifact" /\ c.primary = "cancel") => c.result = "primary"
AdmissionFailureSurvivesLockRelease ==
    (c.phase = "returned" /\ c.site = "admission" /\ c.primary = "io" /\ c.secondary = "io")
        => c.result = "primary"
StartupRetirementPreservesBothFailures ==
    (c.phase = "returned" /\ c.site = "startup" /\ c.secondary # "none")
        => c.diagnostics = {"primary", "secondary"}
=============================================================================
