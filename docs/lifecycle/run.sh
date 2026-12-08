#!/usr/bin/env bash
set -uo pipefail
cd -- "$(dirname -- "$0")" || exit 1
runs=$(mktemp -d "${TMPDIR:-/tmp}/idac-lifecycle.XXXXXX") || exit 1
printf 'TLC configs and logs are in %s\n' "$runs"
failures=0
run() {
    local module="$1" property="$2" constants="$3" variant=default
    local name status verdict spec=Spec directive=INVARIANT expected="${6:-pass}"
    if [[ $# -ge 4 ]]; then variant="$4"; fi
    case "${5:-}" in
        temporal) spec=ProgressSpec; directive=PROPERTY ;;
    esac
    name="$module.$variant.$property"
    printf 'SPECIFICATION %s\n%s\n%s %s\n' "$spec" "$constants" "$directive" "$property" > "$runs/$name.cfg"
    tlc -deadlock -workers 1 -metadir "$runs/$name.states" \
        -config "$runs/$name.cfg" "$module.tla" > "$runs/$name.log" 2>&1
    status=$?
    if [[ $status != 0 ]] && rg -q "Invariant $property is violated|Temporal properties were violated|Action property $property is violated" "$runs/$name.log"; then
        verdict=counterexample
    elif [[ $status == 0 ]] && rg -q 'No error has been found' "$runs/$name.log"; then
        verdict=pass
    else
        verdict=tool-error
        tail -18 "$runs/$name.log"
    fi
    if [[ $verdict != "$expected" ]]; then
        failures=$((failures + 1))
        printf '%s expected %s, got %s. See %s\n' "$name" "$expected" "$verdict" "$runs/$name.log" >&2
    fi
    if [[ $verdict == counterexample && $verdict == "$expected" ]]; then verdict="expected counterexample"; fi
    printf '%s | %s | ' "$name" "$verdict"
    rg 'distinct states found' "$runs/$name.log" | tail -1 || printf 'see log\n'
}
for property in CancellationStatus CancellationStage TerminalRecord SaveHasPublishedRow ClosedBeforeTerminal ConfirmedPersistence TerminalIOFailureRetries; do
    run BatchLifecycle "$property" $'CONSTANT MaxFaults = 2\nCONSTANT Steps = 2'
    run BatchLifecycle "$property" $'CONSTANT MaxFaults = 3\nCONSTANT Steps = 3' larger
done
for property in LintRejectsPipes ScriptsRejectPipes; do
    run BatchInputs "$property" ''
done
for property in RegularOnlyFinishes RegularFilesAreRead ExecutionReadsPipesWithWriters; do
    run BatchInputs "$property" '' progress temporal
done
for property in SecondMutationRequiresDurableFirst PartialSecondNeverSavedByIdac ConfirmedRecoveryRetainsFirstEdit SuccessfulBatchContainsBothEdits RecoveryIsReportedInJournal ProviderSaveRequiresUnconfirmedClose; do
    run BatchDurability "$property" ''
done
hosted_constants=$'CONSTANT AllowOwnerLoss = TRUE\nCONSTANT AdmissionClients = {a, b}'
confirmed_host="$hosted_constants"$'\nCONSTANT ConfirmOwnerAfterPublication = TRUE'
for property in SavedClose ReleaseBeforeSuccess AckMatchesDisk SerializedAdmission NoAdmissionWithoutOwner NoUnauthorizedSave SaveAtMostOnce RecoveredRegistrationIsAuthorized OrphanDiscardCanRegister; do
    run HostedLifecycle "$property" "$confirmed_host"
done
run HostedLifecycle NoAdmissionWithoutOwner "$hosted_constants"$'\nCONSTANT ConfirmOwnerAfterPublication = FALSE' prior_admission invariant counterexample
for backend in hosted headless gui; do
    for property in NoAbandonedCustody UnconfirmedMutationNotCheckpointed UnconfirmedMutationBlocksRequests UnconfirmedMutationRequiresRecovery SettledMutationFailureRemainsUsable GUIExplicitSaveOnly HostedRecoveryBlocksAdmission CheckpointContainsOnlyPermittedEffects FailedRestoreRequiresRecovery UnconfirmedDiscardIsReported ProviderSaveRequiresUnconfirmedDiscard ConfirmedDiscardPreventsProviderSave; do
        run NexusLifecycle "$property" "CONSTANT Backend = \"$backend\"" "$backend"
    done
done
for retry in TRUE FALSE; do
    for property in AmbiguousDiscardHasReleaseEvidence PreservedAmbiguousDiscardIsConfirmed DiscardWithinBudget SuccessfulDiscardVerified VerifiedDiscardCompletesOnTime LateEvidenceRetained; do
        run DiscardLifecycle "$property" "$(printf 'CONSTANT Budget = 2\nCONSTANT RetryWhileLeased = %s' "$retry")" "$retry"
    done
done
run DiscardLifecycle AmbiguousDiscardHasReleaseEvidence $'CONSTANT Budget = 6\nCONSTANT RetryWhileLeased = TRUE' retry_window
for property in CustodyReleased SuccessIsSynced PeerCreationHonorsUmask; do
    run ArtifactLifecycle "$property" 'CONSTANT MaxFaults = 1'
done
for property in ArtifactCancellationSurvivesCleanup AdmissionFailureSurvivesLockRelease StartupRetirementPreservesBothFailures; do
    run CleanupLifecycle "$property" ''
done
for property in ClaimsRequireCleanDatabase DiscardProofRequired DiscardSuccessRequiresRequest AutoListsUnconfirmedDiscard VerifiedRetirementCompletes LostReplyPreservesSendGeneration; do
    run LegacyLifecycle "$property" ''
done
for property in SaveSuccessRequiresAcknowledgement SaveSuccessRequiresCleanShutdown SuccessRequiresReleasedWorker ReceiptMatchesRetirement SuccessRequiresVerifiedFiles MatchingVerifiedCloseSucceeds; do
    run CloseReceipts "$property" 'CONSTANT IgnoreSaveOutcome = FALSE'
done
for property in ReleaseBeforeRecoveredSuccess RecoveryNeverReplaysSave SaveRecordImpliesCheckpoint RecoveredSaveRequiresProof; do
    run HostPublication "$property" 'CONSTANT CutBudget = 2'
done
for property in InspectionCancellationSettlesCustody RetirementAckSurvivesTransientFailure CloseUsesCurrentSuccessorEvidence PackedCheckpointRequirementSurvivesRetry; do
    run OrphanRecovery "$property" ''
done
for property in ReleaseIsComplete CallerOwnsKernelLock; do
    run HostLockLifecycle "$property" ''
done
for callers in '{a, b}' '{a, b, c}'; do
    recovery_constants=$'CONSTANT RecheckRegistration = TRUE\nCONSTANT Callers = '"$callers"
    variant=two_callers
    if [[ $callers == '{a, b, c}' ]]; then variant=three_callers; fi
    for property in RegistrationRequiresAuthority ProbeDoesNotWaitForLock ProbeLeasePreventsDiscard CloseRequiresReceipt PublishedRegistrationIsReusable; do
        run StartupRecovery "$property" "$recovery_constants" "$variant"
    done
    run StartupRecovery AllCallersFinish "$recovery_constants" "$variant" temporal
    run StartupRecovery AuthorizedRecoverySucceeds "$recovery_constants" "$variant" temporal
done
for property in RecoveredReceiptSurvivesStaleDiscovery RegistrationSurvivesStaleAttach RegistrationSurvivesStaleIdentity; do
    run StartupRecovery "$property" $'CONSTANT Callers = {a, b}\nCONSTANT RecheckRegistration = FALSE' prior_lookup invariant counterexample
done
run BatchLifecycle EventuallyReturns $'CONSTANT MaxFaults = 2\nCONSTANT Steps = 2' progress temporal
run HostedLifecycle AcceptedRetirementProgress "$confirmed_host" progress temporal
run HostedLifecycle OrphanDiscardProgress "$confirmed_host" progress temporal
run HostedLifecycle AdmissionSettles "$confirmed_host" progress temporal
run HostLockLifecycle EventuallyReleases '' progress temporal
run OrphanRecovery EventuallySettlesRecovery '' progress temporal
run CleanupLifecycle EventuallyReports '' progress temporal
run LegacyLifecycle VerifiedRetirementEventuallySettles '' progress temporal
test "$failures" -eq 0
