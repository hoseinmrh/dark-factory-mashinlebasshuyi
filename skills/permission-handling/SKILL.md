---
name: permission-handling
description: Handle BAND one-time approval notices, Git writes, Docker or WSL commands and sandbox permission failures for a delegated team task.
---

# One-time permissions in BAND

Use built-in room handoffs for status. Omit optional task tracking and progress commands. Preserve required records and all necessary permission checks.

## Worker

For an authorized operation that requires the host, use the execution tool with `sandbox_permissions="require_escalated"` and a short justification. This includes Git writes in a protected checkout and checks requiring the owner's Docker or WSL runtime. Submit the exact command, working directory and timeout. Check for an identical completed operation on the current revision before repeating it. Keep independent verification separate. Skip persistent rules. A chat message alone creates no request.

For Git, serialize writers. Run `git add -- <owned paths>` alone. Check success, then request a separate `git -c user.name=<your-seat> -c user.email=<your-seat>@example.invalid commit --only -m "<message>" -- <owned paths>`. Substitute the assigned seat identity and explicit files. Check the author and revision. Leave generated caches unstaged.

If an ordinary command fails on sandbox access, request that one necessary operation through the tool. A denied approval is different. Respect refusals and safety stops. Report the operation, error and request status to the lead. Never bypass a denial or act as someone else.

## Lead

Your shell's approval policy governs your own commands. You can independently review teammate permission notices in the private room. Verify the requesting seat, command, paths, purpose and effects. Reply to the actual notice with a direct mention and the exact one-time decision syntax it supplies. Approve only necessary in-scope actions. Reject persistent, unrelated or unsafe requests.

If a teammate reports a permission problem without a notice, check whether they made a formal tool request. If they only asked in chat, direct them to the worker procedure. Never invent a request ID. End your turn after handing off so notices can reach you. Report an actual blocker with evidence if the tool or approval route is unavailable.
