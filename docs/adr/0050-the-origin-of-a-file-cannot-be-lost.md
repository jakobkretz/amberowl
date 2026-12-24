# ADR-0050: The origin of a file cannot be lost

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

## Context

Changed files from Strix name it at the top ([ADR-0049](0049-only-the-origin-of-strix-is-named.md)). The check looked for them by comparing with the repository of Strix. It noticed a missing notice, but it recognised a moved file only by its similar text, needed the history of another repository, and would have missed files after a rename of the folder `strix`.

## Decision

- `scripts/strix_files.txt` lists every file from Strix: the hash of the original text, its path there and its path here. A listed file whose text differs from the original has to name Strix. The check works without another repository; with the history of Strix it also notices a sync after which the list was not updated.
- The check also compares with `origin/main`: a notice that names Strix must still be there. Lines never leave the list and their hashes only change with a sync. A deleted file gets the path `-`.
- Code that amberowl wrote itself has its own notice. A new file with code from Strix says so instead.
- The words of the notices and the LICENSE file are fixed in a test.

## Alternatives Considered

### Alternative 1: Keep comparing with the repository of Strix
- **Pros**: no list to maintain.
- **Cons**: fails when that repository is gone, and loses files that were moved and changed a lot.
- **Why not**: the origin has to be provable from amberowl's own repository.

### Alternative 2: Only the list, without comparing with main
- **Pros**: simpler.
- **Cons**: a notice could be removed together with its line in the list.
- **Why not**: that is the mistake the check is for.

## Consequences

### Positive
- Removing a notice fails in the tests, in the commit hook and in CI.

### Negative
- Moving a file from Strix also means changing its line in the list.
- After a sync with upstream the list has to be updated with `--sync`.

### Risks
- A file could be entered as deleted and come back under another name with a rewritten text. That line is visible in the review.
- A program cannot tell whether a new file contains code from Strix. The author has to say so.
- The files of the sandbox image have no own notice yet, because a comment would make every user build the image again. They are exempt in the script (`WAITING`) until the next version of the image.
