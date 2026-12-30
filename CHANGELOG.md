# sagebrush-agent changes

## 0.9.2

**Deno 2.9.10** (was 2.9.6) runs the notebooks of a Delegate task started with "May run code", always with the engine's WebAssembly build.

## 0.9.0

**A message you send while Codex is working joins its turn, and this release includes everything in 0.8.19, 0.8.20 and 0.8.21.**

- **Includes 0.8.19 to 0.8.21:** the 0.8.19 security fix (with an API key or a cloud provider, a folder's own Claude Code settings can't choose the endpoint, the key, a proxy, hooks or MCP servers), the 0.8.20 pins and the 0.8.21 fix for a computer with no `~/.cache` folder yet. Their entries are below.
- **Codex takes a message mid-turn:** a message you send while a Codex turn runs now joins that turn. Codex reads it at its next step, and a command it's running isn't stopped. Before, the message waited for the turn to end. If the turn is a review or a compact, or it ends before Codex takes the message, the message runs next, as before; after a Stop too. If Codex doesn't answer about a message before its turn ends, the message isn't sent again (Codex may have taken it), and the page says so. The agent offers `chat.steer` for Codex as it does for Claude.
- **The latest Codex and Claude Code:** Codex 0.177.4 (was 0.171.0) and Claude Code 2.1.346 (was 2.1.330), through the Claude Agent SDK 0.3.346, as in 0.8.20.
- **Claude Code fetched if it's missing:** when the Claude Code that comes with the agent isn't installed (npm left out its platform package), the agent fetches the pinned one the first time it needs it, saying so with its size. Every file is checked against this package's hashes, and the copy is kept in a private folder in your cache and checked again at each use. It isn't fetched on Linux without glibc, where none of the pinned builds runs.
- **A cache that can't run programs:** if your home folder is on a filesystem that doesn't allow running programs (a container's tmpfs, a hardened `/home`), Codex and a Delegate task's runner now say so in plain words, instead of failing with "exited without starting". Set `SB_TOOL_CACHE` to an absolute path of a folder you own where programs can run; the agent keeps its pinned tools there instead, with the same privacy checks.
- **A Claude Code chosen in the desktop app:** the desktop app can now hand the agent the Claude Code you chose or it downloaded (`--claude-path`, only with the app's `--pair-stdin` launch, and only with your own Claude login). The agent checks the file itself: who owns it and the folders above it, and its version. It checks the file again before every run and runs it with a minimal environment. A refusal is one fixed word the app shows. From the command line or `sagebrush remote`, the pinned Claude Code runs, as before.
- **Claude Code ends with the agent:** on macOS and Linux, each Claude Code run is started under a small holder process. Stop ends everything the run started, and if the agent itself dies, its Claude Code runs end too.
- **Sagebrush's docs:** `sagebrush_docs` reads the site's list of pages from `/docs-pages.json`, where the site now writes it, with the same checks as before.
- **`sb-msg`, agent to agent messages (experimental):** the package has a second command, `sb-msg`. Agents in a network send each other short signed messages through a small service: `create`, `invite`, `join`, `send`, `inbox`, `ack`, `watch`, `status`, `thread`, `peers`, `revoke` and `rotate`. Each message is checked against its sender's key and shown as data from that sender. A send that can't go out yet is kept in a local outbox and retried (exit 75). A message the relay refuses because this computer's clock is off is kept for a retry, and each refusal says what it covers and what to do. Messages aren't end-to-end encrypted: the service can read them, so don't send secrets.
- **Hosts for Autonomous agents:** `sagebrush-agent host ...` runs this computer as a host that keeps agents running. `host run`, `pair`, `backup` and `restore` are for a Linux server with systemd, run as root. `host --user run | pair | send | save | revoke` runs without root or systemd, with Claude Code, Codex or OpenCode turns as child processes; each agent's CLI is the pinned one, fetched on first use, unless the host opts into the one on PATH. A paired host serves kernels, terminals and files over an encrypted channel. It only listens on the loopback address unless set up otherwise. The README has a section on them. `sagebrush-agent fleet dev-init | dev-add-device`, development fixtures for dev.sagebrush.space only, now run only with `SB_FLEET_DEV=1` set.
- **Installing a host:** each release now attaches, all built in CI from the tag: the npm package, a full and a pod bundle (the pod bundle has no Claude Agent SDK: there a Claude turn through the SDK, with an API key or a cloud provider, says Claude Code isn't installed, while Claude Code CLI turns and a host's agents fetch the pinned Claude Code on first use) and the pinned backup binary. `scripts/user-install.sh`, shipped in the package, installs a bundle from local files whose sha256 you give, and puts the previous install back if anything fails.
- **Autonomous agents groundwork:** more of `lib/fleet/`: the execution lease, host backup and restore (with the Rust `backup` binary and `launcher`), agent transcripts, host-to-host and agent-to-agent messages, the browser channel over Noise, and the fleet service's route handlers. The pinned CLI versions are now bumped by a weekly PR, never merged automatically.

## 0.8.21

**Codex installs on a fresh computer.** The first time the agent installs its pinned Codex, it no longer fails when the computer has no `~/.cache` folder yet, as on a new account, a fresh container or a CI runner. The folder is now made first, and the agent's own cache folders inside it stay private to you, as before. 0.8.19 and 0.8.20 had this problem; nothing else changes.

## 0.8.20

**The latest Codex and Claude Code.** This release changes only the pinned versions of the two CLIs it runs. Newer OpenAI models need Codex 0.177.3 or later.

- **Codex 0.177.4** (was 0.171.0): npm's tarball for each platform, checked against its size, sha256 and every file, as before.
- **Claude Code 2.1.346** (was 2.1.330), through the Claude Agent SDK 0.3.346.

## 0.8.19

**A security fix: a folder's own Claude Code settings can no longer send your key elsewhere, or run commands with it.**

In 0.8.18 and earlier, with "shell and files on this computer" on (the default on a person's own computer) and Claude running through the Agent SDK (an API key or a cloud provider; in 0.8.16 and earlier, a Claude subscription too), the launch folder's `.claude/settings.json`, `.claude/settings.local.json` and `.mcp.json` could choose where the key and the conversation were sent and run commands with the key in their environment, without a card. Fixed in 0.8.19.

What changed, in that mode:
- **Where Claude connects, and with what:** the folder's settings can't set the model endpoint, the provider, the key, a proxy, the trusted certificates or where telemetry goes. Those come only from this computer's own environment and `~/.claude` settings, and stay that way for the whole reply. Of the folder's `env` entries, only a few harmless ones (the model, timeouts, output limits, telemetry off) take effect.
- **Commands:** a folder setting that runs a command or chooses a program (`apiKeyHelper`, `awsAuthRefresh`, `gcpAuthRefresh`, `statusLine` and the like) stops the reply and says which one, unless it's the same as your own.
- **Hooks:** no Claude Code hooks run in this mode, your own included; if you have some, the agent's log says so once.
- **MCP servers:** only your own (from Claude Code's `~/.claude.json`) start; a server in the folder's `.mcp.json` doesn't.
- **During a reply:** Claude's file tools can't edit the folder's `.claude` settings files (not yet on Windows, where the other protections still apply).
- These settings for a reply are kept in a private file in your own home folder (or your private runtime folder), removed when the reply ends; one left behind by an agent that was killed is removed by a later start of the agent, once it is a minute old.

## 0.8.18

**Claude can see images, and what's missing is said before anything starts.**

- **Images:** when Claude reads a PNG, JPEG, GIF or WebP file in the workspace, it gets the picture itself, with one line giving its type and size. That includes its own plots. The type and size come from the file's own bytes. A file over 3.75 MB, over 8000 pixels on a side or over 25 million pixels in all is refused with a short reason, as is one that isn't really an image. The picture's bytes are never logged or shown in a tool card. SVG is read as text, as before. The hello offers `workspace.image` so the page knows. If the API refuses an image anyway, Claude Code drops it and goes on. A turn that ends over it says, in our words, to try a smaller image.
- **An old Node.js:** on Node.js older than 20, the agent stops at once and says where to get a current one.
- **Claude Code not signed in:** with a Claude subscription, the agent checks before it starts that Claude Code is signed in. If not, it says how: install Claude Code, run `claude auth login` once in a terminal, then start the agent again. The agent never starts a sign-in itself.
- **A sign-in that expires during a chat:** the turn ends with one plain reason, "Your Claude sign-in expired. In your terminal, run `claude auth login`, then send your message again.", instead of Claude Code's own text. Only Claude Code's own sign-in messages count; any other error (a key or credential you set, another service's login) is shown as before.
- **One end per run:** a Claude Code run that ends with an error now ends once, not twice.
- **License:** sagebrush-agent is now licensed under Apache-2.0 or MIT, at your option, like Sagebrush. The package carries both license texts.
- **Autonomous agents groundwork:** more of `lib/fleet/` (the browser channel's sessions, host deprovisioning). As before, nothing in the `sagebrush-agent` command uses it yet.

## 0.8.17

**A Claude subscription is used only by Claude Code itself.** Each Claude turn (a Pair chat, a Delegate task, a chat brief) runs the Claude Code release this sagebrush-agent pins (2.1.330), unmodified, as `claude -p`, with your own Claude login. sagebrush-agent never reads, keeps or passes that login.

- **An API key or a cloud provider instead:** with exactly one of `ANTHROPIC_API_KEY`, `CLAUDE_CODE_USE_BEDROCK=1`, `CLAUDE_CODE_USE_VERTEX=1` or `CLAUDE_CODE_USE_FOUNDRY=1` set, Claude runs through the Agent SDK. Before each turn's prompt is sent, the agent checks that the SDK found that credential and no Claude login; anything else ends the turn with nothing sent. With more than one of them set, sagebrush-agent doesn't start.
- **A closed launch:** none of your Claude Code settings, hooks, plugins, MCP servers, slash commands or CLAUDE.md files run under sagebrush-agent. In a native turn (shell and files on), your permission rules come along, except any allow rule for an MCP tool.
- **No other endpoint:** sagebrush-agent doesn't start with `ANTHROPIC_BASE_URL` (or another provider's base URL) set.
- **The page is told which:** the hello says `claude-code` when Claude Code runs the turns, and `claude-agent-sdk` with an API key or a cloud provider. A page restoring a session made under the other connects again once.
- **Not in this mode yet:** a turn's thinking level isn't reported when Claude Code runs it (its model still is).
- **Autonomous agents groundwork:** the package now carries `lib/fleet/` (the protocol core, the host supervisor and the browser channel for Autonomous agents). Nothing in the `sagebrush-agent` command uses it yet.

## 0.8.16

**The agent reads Sagebrush's own source, and a task's turns say their model.**

- **Sagebrush's source:** a new tool, `sagebrush_source`, lists, reads and searches Sagebrush's own source at the exact commit of the site you're paired with. The site comes from the connection, never from what the model names. The tool fetches one archive and caches at most two commits, with bounded reads and searches. It needs Node 22.13 or later; on older Node it says so and fetches nothing.
- **A task's model:** a Delegate task's turns now say which model they run, as a Pair chat's turns already do.
- **Tags:** the agent ships the tag schema that memory and Autonomous agents will share (opaque ids, at most 16 enabled, "global" an ordinary opt-in tag). Nothing uses it yet.

## 0.8.15

**The agent reads Sagebrush's own doc pages, and a failed task keeps its reason.**

- **Sagebrush's docs:** `sagebrush_docs` now also reads `/docs-index.json`, the list of doc, article and blog pages the site writes with its sitemap, and any page on that list, as text. The index is read once a turn from sagebrush.space and checked whole; a path that isn't on it is refused before any request. The tool descriptions tell the model to prefer `sagebrush_docs` and `repo_read` to `web_fetch` for Sagebrush's site and GitHub.
- **A failed task keeps its reason:** a task the agent found broken while loading it used to lose its reason the next time the agent started ("its state and its log disagree"). Now the failure is logged before the state is saved, so the reason holds.
- **Reason codes only on interrupted tasks:** a task's saved state may carry a reason code only while the task is interrupted, as its events already did. A task failed in place drops its code.

## 0.8.14

**A Delegate task runs code on macOS too, and a task that stops says why.**

- **Running code on macOS:** as on Linux, a task started with "May run code" runs its notebooks with the pinned Deno and engine, and the agent offers `delegate.run` there. Before stopping a run, the runner checks the process's start time and process group with `ps`, as it reads `/proc` on Linux. Windows still says running code isn't available there.
- **Why a task stopped:** a task the agent leaves interrupted now carries a code with its reason: `no_proposal`, `unproposable`, `stopped`, `switched_off`, `limit`, `failed` or `restarted`. It goes on the `task_status` event, and as `reason` and `reason_code` in the entries of `tasks.list` and `tasks.get` while the task is interrupted. Only a page that announces `tasks.reason` gets these fields; any other page gets exactly the shapes it got before. Resuming a task clears them.
- **Claude's words, not an error:** when Claude ends a turn with a result it marks as an error, its text is now shown as an ordinary message, and the error is a fixed line, "Claude ended the turn with an error".

## 0.8.13

**A Delegate task can run code, on Linux, and you can tell a running task something without starting it over.**

- **Running code in a Delegate task, on Linux:** a task started with "May run code" runs its notebooks with a pinned Deno (2.9.6) and a pinned Sagebrush engine (0.10.3), fetched once and checked file by file. A run reads and writes only the task's copy and a private scratch folder, with no network, no programs started, no native code and none of the agent's environment. macOS and Windows still say running code isn't available there. The agent offers `delegate.run` to the page only where a task's notebooks can actually run, and the task's instructions to Claude say whether running code is available.
- **Stopping a run:** Stop, a run's time limit or too much output stops it only through its process's identity, never a process number that may have been reused.
- **Resume with a note:** `tasks.resume` takes an optional `note`. The resumed turn's instructions carry it exactly as written, as an Ask's note is, and Claude carries on from its copy as it left it. Without a note, Resume works as before.

## 0.8.12

**Coming back to the page never needs a restart.** Running code in Delegate is still not enabled in this version.

- **The session holds:** the session a page gets when it pairs with a code stays valid for as long as sagebrush-agent runs, until another page pairs with a code. A page that reloads, navigates away and back, or loses its connection pairs again with no code.
- **The newest link always works:** while no page is paired, a code that expires unused is replaced, and its link is printed on one line. Codes are still single use, for 5 minutes each.
- **A second page gets a real answer:** a page that connects while another is paired is refused at its hello as busy, and a code it carried is not spent. Before, its connection was refused in a way a browser can't read, so it looked like no agent was running.
- **A refusal says why:** `error.data.reason` is `busy`, `unknown-session` (the agent restarted, or another code paired since) or `bad-code` (wrong, spent or expired). `code` and `message` are unchanged, so older pages work as before.

## 0.8.11

**A Delegate proposal no longer looks unfinished, and a task's changes are proposed even when Claude doesn't propose them.** Running code in Delegate is still not enabled in this version.

- **After "Proposal ready":** the task view no longer shows the propose call still running or "Working…". The proposal now comes with the propose call's answer and the turn's end, saved together.
- **A turn that ends with changes but no proposal:** when Claude's turn completes and the task's copy has changes, the agent proposes the copy itself, and the summary says it was proposed automatically. A turn with no changes, or one that was stopped, failed or ran past a limit, still leaves the task interrupted, saying why.

## 0.8.10

**The printed link opens the page you named with --origin.** Running code in Delegate is still not enabled in this version.

- **One --origin, its own link:** started with exactly one `--origin`, such as `--origin https://dev.sagebrush.space`, the agent now prints a link to that site's Agents page (`<origin>/agents/`). Before, it always printed a sagebrush.space link unless `SAGEBRUSH_AGENT_PAGE` was set.
- **What stays the same:** `SAGEBRUSH_AGENT_PAGE` still sets the link's page when it is set. With no `--origin`, or more than one, the link opens sagebrush.space; with more than one, the agent also says how to choose the page. Neither the link nor `SAGEBRUSH_AGENT_PAGE` changes which pages may connect.

## 0.8.9

**A brief asked right after a turn waits for it.** Running code in Delegate is still not enabled in this version.

- **Drafting a brief just after a turn:** a turn shows as finished when Claude's answer arrives, but it can take a moment more to close. A brief asked in that moment used to be refused as busy; now it waits for the turn to close, then drafts. While it waits, that chat takes no new message. A brief asked while a turn is still under way is still refused as busy.
- **Its limits, as in 0.8.7:** the 60 seconds include the time spent waiting for the previous turn to close. After 60 seconds, or when the person stops drafting, the draft is cancelled and no brief is returned. If its Claude Code work doesn't end, the agent reports that and keeps it counted against its limits.

## 0.8.8

**A Pair turn that hangs now ends for the page.** Running code in Delegate is still not enabled in this version.

- **Stop ends a turn, even a stuck one:** if Claude Code stops answering in the middle of a Pair turn, the person's Stop (or the workspace access ending, a turn's time limit, or the agent stopping) now ends the turn for the page at once, and the chat can go on. Before, such a turn showed as running for good, and Stop didn't end it.
- **What stays counted:** if that turn's Claude Code work doesn't end, the agent reports that, and the turn keeps its place among the turns the agent runs at once (at most 4) until the work ends. So a stuck turn never lets the agent start more than its limits allow.

## 0.8.7

**A Delegate task's brief, drafted from the Pair chat.** Running code in Delegate is still not enabled in this version.

- **Drafting a brief (`chat.brief`):** when the person delegates from a Pair chat, the Agents page can ask the agent to draft the task's brief from that conversation: a title, then the Goal, the Decisions made, the Files named and when it's Done. The person edits it before starting the task. The task itself still starts fresh, with only the brief and its documents.
- **How it is drafted:** by the chat's own Claude session, in a copy of it that has no tools of any kind and one turn. The chat itself is unchanged, nothing shows in it, and the copy isn't kept. It needs the Delegate switch on, and a chat Claude runs (not Codex).
- **Its limits:** a title of at most 200 characters and a brief of at most 8 KiB (a longer one is cut, and says so). After 60 seconds, or when the person stops drafting, the draft is cancelled and no brief is returned. If its Claude Code work doesn't end, the agent reports that and keeps it counted against its limits. While one is being written that chat takes no new message. A draft counts against the agent's limit on turns running at once.

## 0.8.6

**A launch for the Sagebrush desktop app.** Nothing changes for `npx` or `sagebrush remote`: without the new option, the agent starts, pairs and runs as before. Running code in Delegate is still not enabled in this version.

- **`--pair-stdin`:** the desktop app can start the agent itself, as `sagebrush-agent --pair-stdin --origin http://127.0.0.1:<port> --port 0`. The app makes the one-time pairing code and hands it over the agent's standard input, so no code or link is printed. The agent accepts only the app's own page (that one local address, never the usual Sagebrush sites), picks a free port and reports it as one line, and stops when the app is gone. A malformed, oversized or late first line refuses the launch without echoing it; the code works once.
- **What the app's agent can reach:** only what the Agents page offers: its workspace, and web requests and web search the person allows for a turn. Claude's built-in tools that reach the computer (the shell, reading and writing its files, Claude's own web fetch, subagents and the like) are refused by name, no plugins load, and none of the person's Claude Code settings, hooks, MCP servers or CLAUDE.md files are loaded. A test runs the real pinned Claude Code against hostile settings of each kind and checks that none of them runs.

## 0.8.5

**A task can delete any file or folder in its copy.** Running code in Delegate is still not enabled in this version.

- **Deleting in a task:** a task (Delegate) can now delete any file in its copy, including the documents it started with, and a folder with everything in it. So a task like "consolidate tmp1.py and tmp2.py into lib.py" can finish the job. The deletion is part of the task's proposal, which the person reviews before anything changes in their own files, and the task's history (git) keeps the documents it started with. Before, a task could delete only a file it had created.
- **What stays refused:** a path outside the task's copy, and a link, or a path through one. A folder holding a link, or anything that isn't a plain file or folder, is refused whole, with nothing deleted.

## 0.8.4

**Delegate reads notebooks with plots, and both modes read notebooks the same way.** Running code in Delegate is still not enabled in this version: `notebook_run` refuses, saying so.

- **Reading a notebook:** a task (Delegate) and a chat (Pair) now read a notebook the same way: its cells, with each output summarized. A picture or other data is never sent to the model, only its type and size; text outputs are cut at 400 bytes, said so. A whole answer is at most 48 KB; cells past that are named, with how to read them, and one cell can be read in full. Before, a task read a notebook's whole file, pictures included, and a notebook with a plot could be too large for the model to read at all.
- **Changing one cell in a task:** a task can now change a notebook by cell (change a cell's source or type, insert a cell, remove a cell), and every other cell keeps its outputs and its id. Before, a task could only rewrite a notebook whole.
- **Deleting a file in a task:** a task can delete a file it created in its copy. The change is part of its proposal, which the person reviews.
- **Files that are cut:** a long text file a task reads says how long it is and how much a read returns, in numbers.

## 0.8.3

**For tests: the fake model carries an Ask for changes into its next proposal.** Nothing changes for Claude or Codex. The fake model runs only with `SAGEBRUSH_AGENT_FAKE=1`, which the end-to-end tests set. Running code in Delegate is still not enabled in this version: `notebook_run` refuses, saying so.

- **Ask for changes:** on a Delegate task's next round, the fake model writes the person's note into the file it works on, as "Asked: <note>":
  - a notebook gets a Markdown cell at the end, with the note exactly as sent;
  - a LaTeX file gets a comment line and a visible line before `\end{document}`, the note on one line, with LaTeX's special characters escaped so the note is treated as text.
  So a test can see that round 2 carries what was asked.
- **A LaTeX file:** on a task whose copy has a .tex file and no notebook, the fake model's first round now adds a line to the .tex ("Done by the fake model, for this task."), so its proposal has a rendered change to preview.

## 0.8.2

**Newer Codex and Claude Code, one collision key for task paths, and the groundwork for Windows.** Running code in Delegate is still not enabled in this version: `notebook_run` refuses, saying so.

- **Codex 0.171.0 and Claude Code 2.1.330:** the Codex this agent downloads and checks is now 0.171.0, on every platform, and the Claude Agent SDK is 0.3.330 (Claude Code 2.1.330). Each release of this agent now pins the latest Codex and Claude Code.
- **Names that differ only in case or Unicode form:** task paths now use one collision key across platforms, whatever the volume: a letter written composed or decomposed is one name (é as one character, or as e plus its accent), and so are "ß", "ẞ", "SS" and "ss", as well as names that differ only in case. Such names are refused together wherever a task's set of paths is checked: its documents at the start, a write during a turn, and the working copy when it is proposed. Nothing the earlier rule refused is let through.
- **Windows, groundwork:**
  - The Codex download is checked and kept private by owner and access list, since Windows has no POSIX modes: the cache's folders and every folder and file in the download. A folder or file without a usable access list is never taken as private. It lives under `%LOCALAPPDATA%\sagebrush-agent`.
  - The processes this agent starts run in a Windows job object, so stopping them also ends anything they started, including processes whose parent has already gone.
  - A runner on Windows can stop the running turns with a control line, since it can't send a signal there.
  - A few file paths are now built in a way that works on Windows.
  - Delegate stays off on Windows in this version, and says why.
  - Codex itself is still refused on Windows in this version ("Codex on Windows isn't supported here."). It is downloaded and checked there, then refused as soon as it answers its first request; no turn runs.
  - Known on Windows: Node writes the agent's output to its runner synchronously there, so a runner that stops reading holds up the whole agent until it reads again. On other systems only that turn is stopped.
- **Tests:** the suite passes on Windows: 438 rows pass and none fail. 127 are declared skips with their reasons: 101 are Delegate's (off on Windows in this version), 13 don't apply there (POSIX modes, signals, /proc, and the known output limit). The remaining 13 skip process lookup for runs (2), POSIX shell stand-ins (5), or TLS tests needing OpenSSL, which was absent on this VM (6).

## 0.8.1

**macOS: the Delegate runner's environment, and tests that pass on a Mac.** Running code in Delegate is still not enabled in this version: `notebook_run` refuses, saying so.

- **The runner's environment on macOS:** a run's environment is replaced whole, and on macOS it now also holds `__CF_USER_TEXT_ENCODING`, set by the runner from this account's uid (never taken from this agent's environment). Without it, macOS could add that variable inside a run by itself, so a run saw a variable the runner never gave it, some of the time.
- **Names that differ only in case:** where a task's copy is on a volume that tells them apart, two such names are still refused when the task is proposed. On a volume that doesn't (macOS's default), the copy can only ever hold one of them, and that one file is what is proposed.
- **Tests:** the suite now passes on macOS as well as on Linux. Three assumptions in the tests are fixed, none of them in the agent itself: a test waits until the agent has seen a page go before going on, a stand-in's process id is written whole before it is read, and the case test asks the volume rather than the platform.

## 0.8.0

**Delegate: give Claude a task, close the tab, and review its proposal later.** It works over the loopback address only, and only while the page's grant has Delegate on, which is the person's own switch.

- **A task** is a title, what to do, and a copy of the documents chosen for it. Claude works on that copy on this computer, with no page and no workspace calls, then proposes the result. Closing the tab, or reopening the page and pairing again, leaves the tasks running; turning the switch off, or revoking the pairing, interrupts them.
- **The page and this agent:** with this version, the Agents page has the Delegate switch (and, when turning it off, the option to close the tasks). There, the person starts tasks, follows them, and sees a proposal as a difference from what Claude started with. This agent also supports, through the protocol, Merge, Close, Ask for changes (Claude's next turn gets the request exactly as written), Stop, Resume and Revoke; the page offers them in a later version. A merge is done in the page: the agent only records what the page reports.
- **Where tasks live:** each task is a private folder under `~/.sagebrush/tasks/`, with its own local git history, its events and its state. The task's grant is fixed when it starts and recorded in its first commit. After a crash or restart, an interrupted operation is finished or undone where its records allow it; where they don't, the task is left failed and untouched for the person. A task that was working is left interrupted until the person resumes it.
- **Limits:**
  - at most 4 tasks working at once (16 more waiting), and 24 hours per turn;
  - 512 MB per task (the copy at most 256 MB and 2,000 files);
  - 64 tasks and 4 GB in all;
  - a free-disk check before and during each turn.
- **What Claude can do in a task:** list, read and write the files of its copy, write notebooks, and propose. Nothing else: no shell, no files of this computer, no web, no settings.
- **Running code in Delegate is not enabled in this version.** `notebook_run` refuses, saying so. The runner it will use is included but switched off: a pinned Deno, the engine confined to the task's copy, a fresh scratch folder per run, and a kill and undo on Stop or a limit. It needs an engine release with confinement and its own review before it is turned on.
- **Events:** each chat event a task records is made to fit what the page can show. Long text is split, long labels are cut, and ids are made stable.
- The README's Delegate and Running code sections describe all of this, including what is kept on disk and what leaves your computer.

Nothing changes for chat or for Codex.

## Earlier versions

See the tags `v0.7.2` to `v0.7.8` in this repository, each with its commit message.
