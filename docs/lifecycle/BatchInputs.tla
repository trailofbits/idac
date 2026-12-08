----------------------------- MODULE BatchInputs -----------------------------
VARIABLE i

(* Model one input read by batch.py or a command builder. A pipe with no
   writer can only be opened by the nonblocking regular-file reader. Once a
   writer is present, the model treats the stream as finite and readable. *)
Init ==
    \E mode \in {"execute", "lint"}, path \in {"batch", "decl", "functions", "local_plan", "script"},
       kind \in {"regular", "pipe"}, writer \in BOOLEAN:
        i = [mode |-> mode, path |-> path, kind |-> kind, writer |-> writer,
             phase |-> "choose", reader |-> "none"]

ChooseReader ==
    /\ i.phase = "choose"
    /\ i' = [i EXCEPT !.phase = "open",
                      !.reader = IF i.mode = "lint" \/ i.path = "script" THEN "regular_only" ELSE "stream"]

WriterArrives ==
    /\ i.phase = "open" /\ i.kind = "pipe" /\ ~i.writer
    /\ i' = [i EXCEPT !.writer = TRUE]

Open ==
    /\ i.phase = "open"
    /\ i.kind = "regular" \/ i.reader = "regular_only" \/ i.writer
    /\ i' = [i EXCEPT !.phase = "opened"]

ReadOrReject ==
    /\ i.phase = "opened"
    /\ i' = [i EXCEPT !.phase = IF i.kind = "pipe" /\ i.reader = "regular_only" THEN "rejected" ELSE "read"]

Next == ChooseReader \/ WriterArrives \/ Open \/ ReadOrReject
Spec == Init /\ [][Next]_i
ProgressSpec == Spec /\ WF_i(ChooseReader) /\ WF_i(Open) /\ WF_i(ReadOrReject)

LintRejectsPipes == (i.mode = "lint" /\ i.kind = "pipe") => i.phase # "read"
ScriptsRejectPipes == (i.path = "script" /\ i.kind = "pipe") => i.phase # "read"
RegularOnlyFinishes == (i.mode = "lint" \/ i.path = "script") ~> (i.phase \in {"read", "rejected"})
RegularFilesAreRead == (i.kind = "regular") ~> (i.phase = "read")
ExecutionReadsPipesWithWriters ==
    (i.mode = "execute" /\ i.path # "script" /\ i.kind = "pipe" /\ i.writer) ~> (i.phase = "read")
=============================================================================
