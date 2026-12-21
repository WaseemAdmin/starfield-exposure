# Exposure factory

Exposure was built by four Codex seats in one Band Desktop room, **Starfield - Exposure Official Factory**. The operator set up the room and tools, provided the official task for each stage, and accepted the result recorded by the lead after independent review. The seat handles were retained after the tooling rehearsal and identify the official seats in the Band export and `mandates/`.

| Seat | Model | Responsibility |
| --- | --- | --- |
| `toy-r2-lead` | `gpt-6.3-astra` | Copy forward the accepted baseline, assign file ownership, integrate the next stage and publish the acceptance revision |
| `toy-r2-builder-a` | `gpt-6.3-astra` | Implement and test an independently assigned part of the stage |
| `toy-r2-builder-b` | `gpt-6.2-sol` | Implement and test a second part with separate file ownership |
| `toy-r2-reviewer` | `gpt-6.3-astra` | Check the specification, run isolated verification on the integrated revision, and report fixes or acceptance |

We used Codex with high reasoning effort, workspace-write sandboxing, approvals set to `never`, and web search disabled. The three Astra seats cover integration, the more involved implementation stream and independent review. The Sol seat provides parallel implementation capacity. We rehearsed the four-seat division on Toy.

## Stand up the factory

1. Set up Band Desktop, Git, Docker, a Python 3.12+ virtual environment with `harness/requirements.txt`, and Playwright Chromium. We used Windows for Band and Ubuntu 24.04 on WSL2 for the event harness and Docker. Use the version of the event harness stated in `README.md`.
2. Start with an empty Git result repository, one Band room and four fresh coding-seat sessions that share the result repository. Load each role's corresponding mandate. The transcript in this repository comes from the official room. Existing handles can be reused when the provider limits the number of agents, provided the official room and work remain traceable.
3. Give the seats access to the result repository and the active stage specification. Keep private operator notes, verification internals and later-stage inputs outside seat access. At the start of each stage, provide the complete current task. A delegated task or review includes that complete context. Large messages can be split into ordered parts, with work beginning after the final part.
4. Assign separate files to builders and have the lead own integration. Each seat sends its handoffs and results in the room with direct mentions, candidate revisions and test evidence. Return control after handing off so Band can deliver the next message.
5. Give the sandbox a Git and verification interface. Our file broker accepted `.factory/<id>.request.json` created by atomic rename and returned `.factory/<id>.result.json`. A commit specifies the requesting seat, a message and exact paths under the active `stage-N/`. A verify request specifies the seat and full SHA of the clean current HEAD. The operator-side process runs Docker verification in a disposable clone and returns results through the active stage. The broker's own records and the later-stage suites remain outside the seat workspace.
6. The independent reviewer runs the official isolated check and reads the specification for behaviours the published checks may miss. The lead records the full accepted revision after the reviewer agrees. Tag the revision, deny writes to its stage folder, and compare that folder's Git tree with its tag before subsequent commits and checks. Start the next stage in a new folder copied from the accepted baseline.

For example, at Stage 2 a builder can submit `stage2-builder-docs.request.json` with `{"operation":"commit","seat":"builder-b","message":"Update container instructions","files":["stage-2/RUN.md"]}`. The reviewer nominates a clean revision with `{"operation":"verify","seat":"reviewer","revision":"<full commit SHA>"}`. Launch the official harness from the harness checkout, with the nominated revision checked out in a disposable clone:

```sh
python -m harness run --track exposure --repo /path/to/disposable-clone --stage 2 --mode isolated
```

Compare the revision, mode and claimed stage in the report before accepting. Give the seat the result and logs through the current stage. Keep later-stage probes in the operator's evidence directory.

## What the rehearsal changed

During an early Toy run, the Windows sandbox denied direct Git metadata writes and Docker access. We replaced ad hoc approvals with the narrow commit and verify interface. The Stage 2 rehearsal exercised the interface end to end with a browser-based counter. It passed eight API regressions and four browser checks and rejected a commit aimed at the frozen Stage 1 folder.

In another Toy run, all eight published checks passed but the reviewer found that valid increment and reset requests split across HTTP chunks returned `400`. The lead routed the finding to a builder, then sent the repaired revision back to the reviewer. That rehearsal established why our reviewer checks specified behaviour beyond the official test examples. The official Exposure transcript and Git history record the stages and decisions for this entry.

That review policy caught a real defect in Exposure Stage 1. The published suite passed 8/8 at `3b75ac9`. The reviewer withheld acceptance after finding that a rejected request failed to reserve its retry key, so a later request with the same key could write new data. The lead fixed the refusal history in `4b2eea7`. The reviewer repeated the scenario after restart and state transfer, reran the official suite and cleared the hold. The messages and both revisions remain in the submitted record.

## Cost and time

The accompanying `usage.json` reports uncached input, cached input, cache writes and output tokens from the Codex sessions attached to this room. The account's Codex entitlement records token totals and timestamps. Room elapsed time runs from the first seat message to the last and includes the pause between Stage 1 and Stage 2.

The Band room elapsed time was **2 h 41 min**. The export contains 1,338 agent events.

The four sessions would cost an estimated **$31.56** at OpenAI's Standard API rates. The three GPT-6.3 Astra sessions account for **$29.84**, and the GPT-6.2 Sol session accounts for **$1.72**. The estimate uses the recorded token counts across all four stages. [Cost calculation and pricing sources](MODEL-COSTS.md)
