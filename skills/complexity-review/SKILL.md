---
name: complexity-review
description: Challenge time and memory assumptions in a proposed algorithm, then trace the integrated code for expensive reachable inputs and missed choices.
---

Derive a valid case and result independently before inspecting the code. Identify independent dimensions, joint limits and reachable combinations. Ask what is repeated per item, group, iteration and request. Compare concentrated and diverse inputs. Include a small fixed bound in estimates and avoid multiplying incompatible maxima.

Before dependent implementation, identify the assumption most likely to force redesign and one observation that would overturn it. Use a short probe when it could change the choice. Continue unrelated work.

At integration trace the actual call through helpers, storage, invalidation and output. Count distinct states versus repeated evaluations. Estimate peak space, cumulative work and the worst single operation separately. Look for repeated scans, decoding, sorting, fan-out and search. Check any reuse against all inputs that can change the answer. Challenge shortlists with a legal choice just outside the cutoff.

Vary one constraint at a time. Give the owner one discriminating experiment with expected result and predicted growth. Separate a proven defect from a timing hypothesis. After a fix check equivalence and whether cost moved to updates, first reads or another operation.
