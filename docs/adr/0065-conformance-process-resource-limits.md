# ADR-0065: Enforce candidate output limits during execution

**Status**: Implemented locally; review pending
**Date**: 2026-11-30

## Context

The standalone runner redirected candidate output to a temporary file and checked its size after exit. A faulty candidate could exceed the promised output limit and consume disk space before the limit was checked.

## Decision

Read candidate stdout incrementally into at most the output limit plus one byte. Terminate the candidate as soon as the limit is exceeded. Feed stdin on a separate worker so candidates that refuse input cannot block timeout handling. A common monotonic deadline covers input, output and process exit. Each candidate starts in a new process session on POSIX, and cleanup terminates that session's process group. Other platforms terminate the directly launched process. The existing exact JSON result comparison and explicit refusal contract remain in force.

## Alternatives

A temporary output file avoids pipe buffering but does not bound disk use. Waiting with a fully buffered communicate call can retain arbitrary output in memory. Candidate execution inside an operator-provided sandbox can add operating-system enforcement independently.

## Consequences

The runner bounds captured stdout and detects oversized output during execution. POSIX process-group cleanup covers ordinary children that retain the candidate session. Processes that deliberately escape that session require host isolation. Candidate execution still needs the operator's sandbox when testing untrusted code.

## Validation

Controls exercise an output flood, unread stdin, closed stdout followed by a hang, and a child that retains stdout after its parent exits. The flood test confirms the process is stopped before writing its completion marker. Both frozen corpora run through the unchanged candidate entry points.
