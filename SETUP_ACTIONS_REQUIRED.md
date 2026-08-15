# Setup — Actions Required From You

Everything in this repo is built and passing. This file lists the few things only you
can do, because they involve **your** accounts and **your** machine.

**Total time: about 5 minutes.** Only step 1 is required.

| # | Action | Required? | Time |
|---|---|---|---|
| 1 | [Install the Python dependencies](#1--install-the-python-dependencies) | **Yes** | 1 min |
| 2 | [Get a free Groq API key](#2--get-a-free-groq-api-key) | For AI stages | 2 min |
| 3 | [Set the key as an environment variable](#3--set-the-key-as-an-environment-variable) | For AI stages | 1 min |
| 4 | [Verify it works](#4--verify-it-works) | Recommended | 1 min |
| 5 | [Install the SLC CLI](#5--optional-install-the-slc-cli) | Optional | 1 min |
| 6 | [Push to GitHub](#6--optional-push-to-github) | Optional | 2 min |

Without steps 2–3 the agent still runs — you get local observation, deterministic
detection, memory, reports and `NEEDS HUMAN REVIEW`. You just don't get AI reasoning.

---

## 1 · Install the Python dependencies

Python 3.11 or newer. You have **3.13.9**, so you're fine.

```powershell
cd d:\loop-engineering-projects\project-08-final
pip install -e .
```

That installs `psutil` and `groq` and puts a `securitywatcher` command on your PATH.

<details>
<summary>Prefer not to install into your global Python? Use a virtual environment.</summary>

```powershell
cd d:\loop-engineering-projects\project-08-final
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[test]"
```

Re-activate with `.\.venv\Scripts\Activate.ps1` in any new terminal.
</details>

Already present on your machine: `psutil 7.1.3`, `groq 1.0.0`, `pytest 9.0.2`. So this
step may already be satisfied — `pip install -e .` just registers the package itself.

---

## 2 · Get a free Groq API key

Groq's free tier is generous and needs no credit card. This project uses **at most two
calls per scan cycle**, and none at all when nothing new appears.

1. Go to **<https://console.groq.com>**
2. Sign in with Google, GitHub, or email.
3. In the left sidebar click **API Keys**.
4. Click **Create API Key**, give it a name like `security-watcher`, and click **Submit**.
5. **Copy the key immediately** — it starts with `gsk_` and is shown only once.

If you lose it, delete that key and create another. There's no way to view it again.

### Which models this uses

Set already, no action needed — listed so you know what you're spending:

| Stage | Model | Why |
|---|---|---|
| Analyst | `openai/gpt-oss-120b` | Stronger reasoning for the first assessment |
| Checker | `openai/gpt-oss-20b` | A *different* model, so the review is genuinely independent |

Both support Groq's strict JSON-schema structured outputs, which is what stops a model
from returning free prose where a security verdict is expected.

Override either with `WATCHER_ANALYST_MODEL` / `WATCHER_CHECKER_MODEL` if you like — but
keep them different models, or the checker is just the analyst re-reading itself.

---

## 3 · Set the key as an environment variable

The key is **only ever read from the environment**. It is never written to state,
reports, logs, or spec files.

### Windows — permanent (recommended)

```powershell
setx GROQ_API_KEY "gsk_your_key_here"
```

Then **close and reopen your terminal** — `setx` only affects new sessions.

### Windows — current session only

```powershell
$env:GROQ_API_KEY = "gsk_your_key_here"
```

### macOS / Linux

```bash
echo 'export GROQ_API_KEY="gsk_your_key_here"' >> ~/.bashrc   # or ~/.zshrc
source ~/.bashrc
```

### Check it took

```powershell
if ($env:GROQ_API_KEY) { "key is set, length $($env:GROQ_API_KEY.Length)" } else { "NOT set" }
```

> **Do not** paste the key into any file in this repo. Nothing here reads a key from
> disk, and `.gitignore` cannot protect you from a file you've already committed.

---

## 4 · Verify it works

```powershell
cd d:\loop-engineering-projects\project-08-final

# a) the test suite — 255 tests, fully offline, ~7 seconds
pytest

# b) one real cycle with both AI stages
python -m securitywatcher scan

# c) what memory now holds
python -m securitywatcher status
```

**What you should see from (b):** a process count, any indicators, an `analyst:` line, a
`checker:` line, then `FINAL` and `STATUS`.

Exit code `3` is **normal and correct** — it means the run needs human review, which is
what the agent says whenever it can't be sure. `0` means a clean cycle.

<details>
<summary>Troubleshooting</summary>

| Symptom | Cause | Fix |
|---|---|---|
| `mode: degraded — GROQ_API_KEY is not set` | Key not visible to this shell | Reopen the terminal after `setx`, or use `$env:GROQ_API_KEY=` |
| `AuthenticationError` / `401` | Key wrong or revoked | Create a new key at console.groq.com |
| `rate limit` | Free-tier limit hit | Wait a minute, or raise `--interval` |
| `model_not_found` | Model id retired | Check <https://console.groq.com/docs/models>, then set `WATCHER_ANALYST_MODEL` |
| Scan takes ~8 seconds | Normal on Windows | Reading `exe`/`username` needs a handle per process. Use `--cpu-sample 0` to shave ~0.3 s |
| `ModuleNotFoundError: psutil` | Deps not installed | `pip install -e .` from `project-08-final/` |

</details>

---

## 5 · Optional: install the SLC CLI

Only needed if you want to re-validate or extend the spec tree yourself. Requires
**Node 22+**.

```powershell
npm install -g @wewiselabs/slc
slc --version        # you already have 0.1.7
```

Then, from the repo root:

```powershell
slc doctor           # validate spec/ — currently PASS
slc db               # the data model your ARCH describes
slc estimate         # token/cost report for the spec tree
```

To re-run the security audit — it's designed to be driven by an agent, no terminal
interaction needed:

```powershell
slc audit --emit     # writes .slc/run/audit.prompt.md
# ...an agent follows that file and saves .slc/run/audit.output.json...
slc audit --consume  # prints the findings
```

**Note on `slc` (the interactive generator):** running bare `slc` launches an Ink TUI
that needs a real terminal and either an API key or bridge mode. The spec tree here was
authored via SLC's documented *legacy path* — `SLC.md` + `slc_universal_structure.md` as
the rulebook, validated with `slc doctor`. Both are supported; the legacy path is what
works in a non-interactive session.

---

## 6 · Optional: push to GitHub

The repo is initialised with a commit per stage. To publish it:

```powershell
cd d:\loop-engineering-projects
gh repo create security-watcher-loop --private --source=. --push
```

Or manually:

```powershell
git remote add origin https://github.com/<you>/security-watcher-loop.git
git branch -M main
git push -u origin main
```

**Before you push, confirm nothing sensitive is staged:**

```powershell
git status --short
git ls-files | Select-String "state.json|watcher-data|\.env|slc-trait"
```

That last command should print **nothing**. `.gitignore` already excludes
`watcher-data/`, `slc-trait/`, `.slc/`, and every runtime artefact.

---

## Things you do NOT need to do

- ❌ Configure a database — there isn't one. State is a single JSON file.
- ❌ Open a firewall port — the agent exposes no network service.
- ❌ Run as Administrator — it's designed for a normal user. Unreadable processes become
  recorded evidence gaps, which is the correct behaviour.
- ❌ Install Rust — considered and rejected; `psutil` covers every fact the requirement
  lists. The reasoning is recorded in `spec/MEMORY.md`.
- ❌ Set up a scheduler — `watch` and `events` modes run the loop themselves.

---

## Running it for real

Once step 4 passes:

```powershell
# heartbeat: a full cycle every 30 seconds
python -m securitywatcher watch

# event-driven: sleeps until something actually changes (~11x less idle work)
python -m securitywatcher events

# then, from another terminal, wake it on demand:
echo "" >> watcher-data\trigger
```

Ctrl+C stops either cleanly and flushes state.

Artefacts land in `project-08-final/watcher-data/`:

```
watcher-data/
├── state.json          # memory: what it has seen before
├── progress.md         # one line per cycle
└── reports/
    └── 2026-08-15_120000.json
```

## A reminder about what this is

It is **advisory**. It never terminates a process, deletes a file, changes a setting, or
executes anything it observed — and that's enforced by a test that parses the package and
fails the build on a banned call.

When it reports `HIGH` risk, it is asking you to look. It is not telling you something is
malware, and it will not act. That's the whole design.
