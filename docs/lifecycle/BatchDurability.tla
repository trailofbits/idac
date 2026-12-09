----------------------------- MODULE BatchDurability --------------------------
VARIABLE b

(* Compose two mutating batch rows with Nexus save, rollback, and discard.
   BatchLifecycle covers journal I/O cuts in detail. This model follows the
   actual database version through the second request and terminal report. *)
Init ==
    b = [phase |-> "first", live |-> "original", packed |-> "original",
         firstRowPublished |-> FALSE, firstAcknowledged |-> FALSE, secondStarted |-> FALSE,
         secondRow |-> "none", uncertain |-> FALSE, closeFailed |-> FALSE,
         retirement |-> "none", providerSaved |-> FALSE, warned |-> FALSE, rowPublicationFailed |-> FALSE,
         journal |-> [phase |-> "pending", rows |-> <<>>, persistence |-> "pending", ok |-> FALSE]]

CompleteFirst ==
    /\ b.phase = "first"
    /\ b' = [b EXCEPT !.phase = "publish_first", !.live = "first"]

PublishFirst ==
    /\ b.phase = "publish_first"
    /\ b' = [b EXCEPT !.phase = "checkpoint_before_second",
             !.firstRowPublished = TRUE, !.journal.rows = <<"ok">>]

CheckpointBeforeSecond ==
    /\ b.phase = "checkpoint_before_second"
    /\ \E evidence \in {"ack", "lost_before_save", "lost_after_save"}:
        LET acknowledged == evidence = "ack"
        IN b' = [b EXCEPT !.phase = IF acknowledged THEN "second" ELSE "publish_second",
                 !.packed = IF evidence # "lost_before_save" THEN b.live ELSE @,
                 !.firstAcknowledged = acknowledged, !.secondRow = IF acknowledged THEN @ ELSE "save_failed",
                 !.closeFailed = ~acknowledged, !.uncertain = ~acknowledged]

CompleteSecond ==
    /\ b.phase = "second"
    /\ \E outcome \in {"ok", "restored", "restore_failed", "reply_lost"}:
        \E version \in CASE outcome = "ok" -> {"both"}
                            [] outcome = "restored" -> {"first"}
                            [] outcome = "restore_failed" -> {"partial_second"}
                            [] OTHER -> {"first", "both", "partial_second"}:
            b' = [b EXCEPT !.phase = "publish_second", !.secondStarted = TRUE,
                  !.secondRow = outcome, !.live = version,
                  !.uncertain = outcome \in {"restore_failed", "reply_lost"}]

Rows == <<"ok", b.secondRow>>

PublishSecond ==
    /\ b.phase = "publish_second"
    /\ \E visible \in BOOLEAN:
        b' = [b EXCEPT !.phase = IF b.uncertain THEN "discard" ELSE "close_save",
              !.rowPublicationFailed = ~visible, !.journal.rows = IF visible THEN Rows ELSE @]

SaveAtClose ==
    /\ b.phase = "close_save"
    /\ \E evidence \in {"ack", "lost_before_save", "lost_after_save"}:
        LET acknowledged == evidence = "ack"
        IN b' = [b EXCEPT !.phase = IF acknowledged THEN "publish_terminal" ELSE "discard",
                 !.packed = IF evidence # "lost_before_save" THEN b.live ELSE @,
                 !.closeFailed = ~acknowledged, !.uncertain = ~acknowledged]

DiscardAtClose ==
    /\ b.phase = "discard"
    /\ \E outcome \in {"confirmed", "unconfirmed_released", "unconfirmed_live"}:
        b' = [b EXCEPT !.phase = "publish_terminal", !.retirement = outcome,
              !.closeFailed = @ \/ outcome # "confirmed"]

(* Terminal output can fail separately from session close. The detailed
   publication model checks which output can be visible after each cut. *)
PublishTerminal ==
    /\ b.phase = "publish_terminal"
    /\ \E visible \in BOOLEAN:
        b' = [b EXCEPT !.phase = "returned", !.warned = ~visible,
              !.journal = IF visible THEN
                  [phase |-> "terminal", rows |-> Rows,
                   persistence |-> IF b.closeFailed THEN "unconfirmed" ELSE "settled",
                   ok |-> b.secondRow = "ok" /\ ~b.closeFailed /\ ~b.rowPublicationFailed]
                  ELSE @]

ProviderIdleSave ==
    /\ b.phase = "returned" /\ b.retirement = "unconfirmed_live" /\ ~b.providerSaved
    /\ b' = [b EXCEPT !.providerSaved = TRUE, !.packed = b.live]

Next == CompleteFirst \/ PublishFirst \/ CheckpointBeforeSecond \/ CompleteSecond
        \/ PublishSecond \/ SaveAtClose \/ DiscardAtClose \/ PublishTerminal \/ ProviderIdleSave
Spec == Init /\ [][Next]_b

SecondMutationRequiresDurableFirst ==
    b.secondStarted => b.firstRowPublished /\ b.firstAcknowledged /\ b.packed # "original"

PartialSecondNeverSavedByIdac ==
    b.packed = "partial_second" => b.providerSaved

ConfirmedRecoveryRetainsFirstEdit ==
    (b.secondRow = "restore_failed" /\ b.retirement = "confirmed") => b.packed = "first"

SuccessfulBatchContainsBothEdits ==
    b.journal.ok => b.secondRow = "ok" /\ b.journal.rows = <<"ok", "ok">> /\ b.packed = "both"

RecoveryIsReportedInJournal ==
    (b.phase = "returned" /\ (b.closeFailed \/ b.secondRow = "restore_failed")) =>
        b.warned \/ (b.journal.phase = "terminal" /\ b.journal.rows = Rows /\ ~b.journal.ok
                    /\ (~b.closeFailed \/ b.journal.persistence = "unconfirmed"))

ProviderSaveRequiresUnconfirmedClose ==
    b.providerSaved => b.retirement = "unconfirmed_live" /\ b.closeFailed
=============================================================================
