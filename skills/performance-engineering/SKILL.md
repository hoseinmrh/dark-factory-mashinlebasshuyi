---
name: performance-engineering
description: Measure latency, scaling and resource use on first integration, before release and after changes to costly paths or shared state.
---

Start at the real client. Compare repeated trivial requests on reused and fresh connections with server processing time. Multiply steady overhead by actual call count. Separate connection, transfer, compute, persistence and encoding costs without double counting. Confirm a suspected cause with one controlled change.

Vary current size and accumulated work independently. Mix valid writes, changes, corrections and reads. Confirm the fixture reaches the expensive branch. Measure ordinary and reachable combined maxima, early and late. Include the first request after change, repeat, old reads, concurrent updates, restart and each transfer direction where supported. Compare states built by ordinary operations and imports. Check results. Record environment, counts, bytes, median, worst elapsed time and applicable limit per operation.

Report both peak time and projected total for the actual workload. If the total consumes the verification reserve, test a cheaper approach even with fast individual calls. Below half the deadline, continue if correct and affordable. From half through three quarters, investigate growth. Above that, mitigate or demonstrate adequate headroom under realistic limits. These are engineering margins. Any contractual miss blocks release. Preserve the first failure, revision, inputs and operation index. Isolate heavy runs. Recheck the same case after repair, then fresh inputs and the full workflow.
