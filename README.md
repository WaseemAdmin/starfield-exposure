# Fleet Exposure Planner

Exposure turns a fleet's software inventory and published security advisories into daily patch recommendations. It shows which deployments are affected, when they should be fixed, and which upgrades fit the available maintenance slots.

**Starfield x BAND Dark Factory Hackathon · Exposure track**  
**Solo participant:** Waseem Abu Esaid

Four Codex seats in Band Desktop built the service. Two builders handled separate parts of each stage, a lead integrated their work, and an independent reviewer checked the exact commit. In Stage 1, the reviewer caught a retry bug after all eight published checks passed. The lead fixed it, and the reviewer verified the fix after restart and state transfer. [How the factory worked](FACTORY.md)

[View the presentation (PDF)](submission/Fleet-Exposure-Planner.pdf) · [Download the narrated demo (MP4, 2:39)](submission/Fleet-Exposure-Planner.mp4?raw=true)

## Stage results

| Stage | What it adds | Checks in the stage's published suite | Band accepted commit |
| --- | --- | ---: | --- |
| [Stage 1](stage-1/RUN.md) | Fleet, scans, advisories, due dates, and a daily patch plan | 8 / 8 | `4b2eea7` |
| [Stage 2](stage-2/RUN.md) | Four versioning schemes, shared maintenance slots, freezes, and an operations dashboard | 12 / 12 | `190af59` |
| [Stage 3](stage-3/RUN.md) | Dependency-aware upgrades and end-of-day history | 6 / 6 | `376b0f3` |
| [Stage 4](stage-4/RUN.md) | Advisory revisions, late scans, accepted risk, and separate event and knowledge dates | 6 / 6 | `d587a5e` |

The Stage 4 image passed all **32 cumulative published checks** in isolated mode. The organizers apply additional checks and performance workloads during judging. Each stage is a standalone service with its own Dockerfile and run instructions. The `exposure-stage-1` through `exposure-stage-4` tags mark the original accepted snapshots.

## Run locally

Build the Stage 4 image from this repository's root. It runs on Python 3.12 with SQLite and serves the browser dashboard from the same container.

```sh
docker build -t starfield-exposure:stage-4 ./stage-4
docker run --rm --name starfield-exposure -p 127.0.0.1:8080:8080 starfield-exposure:stage-4
```

In another terminal, run `curl --fail http://localhost:8080/health`. Open `http://localhost:8080/dashboard` to see the operations UI. Populate a disposable instance with test data and use its operations token to load the fleet. [Stage 4 run instructions](stage-4/RUN.md)

## Verify the result

Install Python 3.12 or newer, Docker, the event harness dependencies, and Playwright Chromium. Use WSL2 on Windows. Run these from the [official harness checkout](https://github.com/band-ai/starfield-buildathon-2026/tree/eaa253c6a54a2c5bb65bc094519f5508f76f1979), substituting the absolute path to this result repository.

```sh
python -m pip install -r harness/requirements.txt
python -m playwright install chromium
python -m harness check /path/to/exposure --track exposure
python -m harness run --track exposure --repo /path/to/exposure --all --mode isolated
```

## Factory evidence

- [FACTORY.md](FACTORY.md) explains the four roles, the commit and verification broker, and the review loop.
- [Mandates](mandates/) give each seat's role, harness, and model.
- [room.json](room.json) contains the full BAND room export from the four-stage run.
- [usage.json](usage.json) records token usage for the four sessions. At OpenAI's Standard API rates, the estimated total is **$31.56** ($29.84 for Astra and $1.72 for Sol). [Cost calculation](MODEL-COSTS.md)

## License

The original project code and documentation are available under the [MIT License](LICENSE).
