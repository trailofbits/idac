--------------------------- MODULE RetirementEvidence -------------------------

(* Shared fresh-retirement contract. Weak fingerprint evidence requires an
   existing checkpoint observed at the first ambiguous release. The final
   observation may see a usable successor or a newer packed file. *)
DiscardProven(acknowledged, fingerprintExists, fingerprintMatches) ==
    acknowledged \/ (fingerprintExists /\ fingerprintMatches)

VerifiedRetirement(exactReleased, filesUsable, packedRequired, packedPresent, proof) ==
    exactReleased /\ filesUsable /\ (~packedRequired \/ packedPresent) /\ proof

=============================================================================
