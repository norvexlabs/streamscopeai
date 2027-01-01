# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses [Calendar Versioning](https://calver.org/) (`YYYY.M.MICRO`).

## [2027.1.2]

### Before you upgrade

- **BREAKING: the sandbox is now enforced for BYOK too.** In a workspace where the sandbox is at **Enforce**, a pass-through key (`vk-`)
  used outside `ssai run` is refused. Before, it was accepted and marked. A developer who uses BYOK there runs `ssai update`, then `ssai sync`, once,
  and starts the tool with `ssai run`. A workspace at **Observe** or **Off**, a service account and a CI job are not concerned.

### Added

- **BYOK works in a workspace with no personal API keys.** `ssai provision --byok` obtains the key, as it does for the other tools. Before, `ssai`
  said that no BYOK provider matches.
- **The key that encrypts your stored credentials can be changed.** Until now `ENCRYPTION_KEY` was permanent. `ssai-stow secrets rotate ENCRYPTION_KEY`
  changes it in three steps, and everything stored is encrypted again with the new key: nobody enters a credential again. On Docker and the VM each step
  restarts the gateway. The last step is refused while a credential still needs the old key. See **Changing `ENCRYPTION_KEY`** in the Operator Guide.
- **A provider's key can stay in your company's secret store.** In the console, write where the key is instead of the key, for example
  `secret://main/acme/openai#key`. The gateway reads it there, keeps it only in memory, and takes the new value when somebody replaces it. It works
  for LLM, MCP and A2A credentials, web search, detectors, single sign-on and session exports. The operator declares the stores, and the platform administrator
  chooses which secrets each organization may use. Supported: OpenBao, HashiCorp Vault, AWS Secrets Manager and Parameter Store, Google Secret Manager,
  Azure Key Vault, 1Password, Infisical, Doppler, Akeyless, Delinea, CyberArk, and Kubernetes Secrets. OpenBao, Vault, Infisical, Conjur and Kubernetes Secrets were tested with
  the real product, the others only against their published interface. An earlier release does not know references: after a return to one, what uses them is refused. See
  **Secret stores** in the Operator Guide and **Keep keys in your own secret store** in the Admin Guide.

### Fixed

- **Each tool keeps its own workspace.** To set up one tool in another workspace no longer changes the workspace of the others, and `ssai sync`
  no longer fails after it. `ssai status` shows the workspace of each tool.
- **`ssai run codex` starts when plugins are off.** The skills and MCP servers of a folder that the tool's settings turn off are not checked any more.
  They are checked again as soon as something can turn the folder on.
- **The MCP servers of a Codex plugin are now checked before a run.** Those written with the key `mcpServers` were not seen.
- **A check that only records now reads long texts.** In **Observe**, a classifier or a question has at least 30 seconds (less when the gateway is very busy), because nobody waits for it.
  Before, a long web page or a slow model often gave "not checked". The answer no longer waits for a web page to be read.
- **The address of a web page no longer counts as a prompt injection.** A classifier also read the address that the model had asked for, and a long coded
  address looked like an attack. It now reads what the site wrote: the page, and an
  address that the site redirects to. A fetched page no longer repeats to the model the address it asked for.
- **The reason for "not checked" is exact**: there was too much text, or there was not enough time. Before, one sentence said both.
- **A command that works no longer shows an error in the Linux sandbox.** A login shell wrote `.profile: Permission denied` before the output of each
  command, and a small model then ran the same command again and again. The sandbox still does not let the tool read the file.
- **A question no longer closes by itself.** In the console, to open a tab and quickly press an action there could close its question, for example
  **Suspend tenant**, before you answered.

## [2027.1.1]

### Before you upgrade

- **You cannot go back to an earlier release after this upgrade** without a backup. The export rules now name an expert or a detector
  by its identity, not by its name. A rule that names one that no longer exists is kept, and the page says so.
- **BREAKING: your transform programs and transform profiles are deleted by this upgrade. Copy the scripts that you want to keep before
  you upgrade.** Only the programs supplied with the product are there after it, and all of them are off, even those that ran. A workspace that had a transform
  profile of its own follows the Default. After the upgrade, create your programs again, then switch on what you need under **Governance → Transforms →
  Profiles**. Do you use Claude Code with a server that speaks Anthropic Messages but is not Anthropic? Then switch on `server_tool_filter` again if that
  server refuses Anthropic's own tools. A gateway that is not upgraded yet continues with the configuration that it has.
- **Members will read what the experts wrote about their own sessions**, in the portal, also for sessions from before the upgrade. Before,
  they saw only the level. Of a teammate's session, they still see only the level. Do you want to keep it for administrators? Switch off **Show expert alerts** in **Portal & clients**: the
  level is then hidden too.
- **BREAKING, for scripts that call the admin API.** The console needs nothing from you. The `ssai` CLI is not concerned. The main changes:

  | Before | Now |
  |---|---|
  | A limit is a number, `null` or `-1` | A limit is `{"mode": "inherit"}`, `{"mode": "unlimited"}` or `{"mode": "value", "value": 60}` |
  | `rate-limits`, `member-defaults` and `loop-guard` of a workspace | `PATCH /workspaces/{id}/limits`, with only what changes |
  | `/settings` takes any field and any number | An unknown field, or a number out of range, is refused; `ranges` in the answer gives the ranges |
  | `tool_rules` and `app_registry` in `/settings` | `/tool-rules` and `/apps` |
  | `position` of a tool rule | `place`, relative to another rule |
  | `/tool-rule-detectors` | `/tool-rule-choices` |
  | A new tool rule can take the id of a removed one | The id stays taken when the removed rule was a built-in one, or when a profile has a copy of it |
  | `profile_id` moves a tool rule to another profile | A rule stays in its profile: create it in the other one, or copy the profile |
  | `PUT` of a client profile, a downstream provider, an expert profile | `PATCH`, with only what changes |
  | `enabled` and `profile_id` of a transform program | `PATCH /profiles/{id}/transform` with `{"programs": [{"id": …, "enabled": true}]}` |
  | `enabled` of an expert, `expert_ids` of an expert profile | `PATCH /profiles/{id}/expert` with `{"experts": [{"id": …, "enabled": true}]}` |
  | `reset_fields` of a model | `null` in the field to reset |
  | `from_discovery` on models | `/servers/{id}/actions/apply-sync` |
  | `/analytics/apps` | `/apps` |
  | `/experts/agent-models` | `/agent/models` |
  | `experts` of an export rule, by name | `raisers`, by id |
  | `rotate-agent-key`, `rotate-inline-ai-key` of a workspace | `rotate-key` |
  | A service account's own route to revoke a key | `/keys/{id}/actions/revoke` |
  | `automation-accounts` in the portal API | `service-accounts` |
  | A tenant is created, then its first admin is invited | `admin_email` on the creation; the answer has the `invite` |

  A blank name and a value that the API does not know are now refused; some were accepted and ignored. The API reference has each route.
- **BREAKING: a provider's error on a path that the gateway forwards as it is comes back in the gateway's own form.** These are the paths
  you allow under the route policies, such as `/v1/batches`, with a stored key or with the user's own. The status does
  not change. The provider's message is still there when it is in `error.message` or `error`; any other part of its answer, its error `type` and `code`
  included, is not. A program that reads them must use the status.

### Added

- **A new organization is safe from the start.** Add a provider, give it to the Default workspace, add a person: they run
  `ssai run` and work. Nothing else is needed. **An organization that exists already keeps its settings.** In a new one:

  | Area | At the start |
  |---|---|
  | Keys | People have no keys of their own: `ssai` gets them |
  | Sandbox | Required. The internet is open; internal networks, and paste and file-sharing sites, are blocked |
  | Tool rules | They block. The Default workspace uses **In a sandbox**, which also stops `git push`, publishing and deploying |
  | Web pages | The **web** server is set up in each tool, with no command to run. Search waits for a search engine |
  | Personal information | Card numbers, IBANs, the French NIR and the Italian Codice Fiscale are recorded in what people write. To mask them, choose **Block** |
  | Skills and local MCP servers | Only approved ones run |
  | Experts, and the question **Outside the request?** | On, and waiting: they start when you choose an LLM and a decision model. Until then they cost nothing and slow nothing |

  The Admin Guide's *Getting started* shows each step. An app that sends each person's sign-in needs a workspace whose sandbox is **Off**.
- **Give an MCP server to everyone in a workspace.** Turn on **Installed for everyone** beside it, on the workspace's **Access** tab: `ssai
  provision` and `ssai sync` set it up in each tool, without a question.
- **Claude Code gets the gateway's MCP servers from `ssai run`, at each start**, in every sandbox and without one. You no longer
  run `claude mcp add-json` commands: they stay only for a `claude` that you start yourself, and for a server that needs a value of yours.
  Your own servers, and your own `--mcp-config`, still work. A server that your administrator removes is gone after `ssai sync`. Update
  `ssai`, then run `ssai sync` once.
- **The first classifier of an organization reads by itself.** It records web pages, MCP results and results of
  the users' own tools that hide instructions. You choose when it blocks. This is also so in an existing organization that has no classifier yet.
- **Ctrl K finds settings, presets and names in the console**, not only pages. Type some words, such as "cache presets" or the name
  of a workspace: it opens the right tab and marks the setting. In the portal, which has few pages, Ctrl K is removed.
- **A Layered profile can leave out an expert or a transform of the Default**, and says for each one if it follows the Default.
- **The catalog of transforms and of experts says where each item runs**, and **Restore built-in** brings back the supplied ones that you
  changed or deleted.
- **Search in more lists**: client profiles, detection rules, local MCP servers, destination lists.
- **One page for each transform program**, with the code and its test side by side. The test runs the code on the screen, saved or not.
- **Discard beside Save** in every form, and a question before you leave with changes that are not saved.
- **The first admin of a tenant is invited when you create the tenant.** The link is shown at once.
- **Notifications in Slack, in Mattermost or in your own service.** An administrator adds a channel under **Settings →
  Notifications**, and chooses the severity, the kinds and the workspaces it is sent. When a channel fails, the gateway tries again for
  24 hours, and the page shows why. For a session, only the title and a link are sent, never what was said in it. If your chat server has a
  private address, the platform administrator first allows it under **Settings → Egress → Notification channels**.
- **You choose when a budget alerts.** Until now it was at 80 % of the budget. Set another level under **Settings → Budget**: it applies to
  every budget of the organization, in the notifications, on the dashboard and in the portal.
- **You are told before a provider's credential ends.** Enter its end date in the provider's settings: a notification comes in the 7
  days before.
- **The Platform Overview shows the platform's notifications**, such as a new version of the appliance.
- **A session shows its requests that got no answer**, at the place where they happened: a budget or a limit refused them, no server had
  room, the model does not exist, or no provider answered. You read the reason and the message that the client received. The same
  refusal several times in a row is one line with a count.
- **The audit log filters by session, client IP and end user**, in the console and in the portal. **Requests**, at the top of a session,
  opens the list of all its requests.

### Changed

- The prices and the list of models are up to date.
- **In the portal, members now read what an expert found in their own session**: its name and what it wrote. Before, they saw only the level.
  Scores stay with the administrators. To hide all of it, switch off **Show expert alerts** in **Portal & clients**.
- **Explore activity opens on the session alone**, with its sub-agents. Before, it opened with everything that ran at the same time.
  **Wider** shows what ran around the session, and **Narrower** comes back to it.
- **Reset to seed, and a new Portal & clients profile, give the stricter start** that a new organization has: the sandbox required, no personal keys,
  internal networks blocked; for the guardrail, four types of numbers recorded; for skills and local MCP servers, **Locked**.
- **The Overview lists what is left to set up**: a provider, a person, and optionally an LLM, a decision model, a classifier and a search engine.
  Select **Finish setup** and the list goes away for good. Organizations that exist already see it too, until
  an administrator finishes it; it changes nothing by itself.
- **`ssai provision` shows only the command that works.** Where the workspace requires the sandbox, that is `ssai run <tool>`.
- **A new administrator no longer starts with "What's New".** The dialog told them about changes made before they came. It now opens only
  after an upgrade, once for each account, on any computer.
- **No LLM is chosen for the experts of a new organization.** They wait until you choose one, and then also read the sessions from before.
- **Transforms work like experts.** You write a program once, under **Request** or **Response**, and switch it on in the profiles that need it. Before, a program
  belonged to one profile.
- **An expert has one switch, in the profile.** It is no longer also on or off for the whole organization. An expert that was off is now off in
  each profile. An expert or a program that a new release brings is off, and marked **New**.
- **Another profile made the Default changes nothing for the old one.** It keeps its tool rules and its export rules. A **Standalone** profile
  now becomes the Default as it is: the rules of the old Default no longer act in the workspaces that follow the Default. The console asks
  first, and says which rules, experts or programs start or stop there.
- **Every page of the console and the portal now works the same way.** A list is one card with a line for each thing: click its name to
  open it, and find its other actions in the **…** menu. A form has one **Save**. A question comes before each action that takes something away.
- **Some actions moved.** The most used ones:

  | Page | Where it is now |
  |---|---|
  | **Gateways → LLM**: Sync now, Review, Edit, Delete of a server | The menu of the server |
  | **Gateways → LLM**: Enable all, Disable all | The menu of the server's models |
  | **Gateways → LLM**: Remove built-in, Reset catalog | The menu of the model catalog |
  | **Gateways → MCP**: Edit, Delete, move up and down | The menu of the row |
  | **Experts**: Edit, Test, Delete of an expert or a detector | The name opens it; the rest is in the menu |
  | **Auth → Accounts**: Enable, Disable | The menu of the person |
  | **Keys**: Edit budget, Rotate, Revoke | The menu of the key |
  | **Transforms**: code, filters, priority | The page of the program, which opens after you create it |

- **Service accounts have one name.** The portal called them automation accounts.
- **The rule editor offers only the choices that work together**: the place, the scope, the action and the condition.
- **A model's type is always stated.** **Auto** is no longer a choice for a model that is stored; its present type is shown.
- **Titles and buttons are written in one style**, and the smallest texts are larger.
- **One organization cannot hold up the session exports of the others.** An organization exports one session at a time on each replica of
  the admin API. A second export asked at the same moment is refused, and works once the first one is finished. An
  installation with a single organization had two at a time.
- **Access requests are notified for each workspace**, once a day each, instead of once for the whole organization.

### Security

- **The copy of the database that an upgrade makes is encrypted, and old copies are deleted** (Docker and VM). It is encrypted to your
  backup recipients; with none, it stays plain and the upgrade warns you. The last three copies are kept, and the one that a rollback
  needs. **This upgrade deletes the older ones**: save them elsewhere first if you need them. `ssai-stow restore --input` loads one.
- **An install directory whose `.env` does not name its Compose project is refused** by `ssai-stow`, with the line to put back.
- **An A2A task is reached only by who started it.** Everyone with access to an agent could list, read, continue and cancel the tasks of the
  others, also from another workspace. The gateway now remembers who started each task and each conversation. To anyone else, the task
  does not exist, and the list of tasks holds only their own. The owner is one account in one workspace. A task started before this
  upgrade is no longer reached through the gateway. A conversation started before it belongs to the first person who continues it.
- **A provider's whole error answer is no longer returned** on the paths that the gateway forwards as they are: it could name the account
  behind a stored key. The client gets the status and the error message, as on the other paths.

### Fixed

- **The experts are told when the client did not wait for the answer.** Some tools ask for a title and close before it comes. The experts
  often took this for a mistake of the model, and found something **Major** in a session that has no answer. A small model can still
  make this mistake, but rarely.
- **A request to a model with no price is no longer marked "Estimated cost"** when the client left before the end. There is no cost to
  estimate: it is marked **Unpriced**.
- **`ssai provision` ends once the gateway had the time to learn the new key**, three seconds at most. A tool started at once after it, in a script or a CI job, was refused
  with "invalid API key".
- **OpenCode and Continue work in the sandbox with a gateway on the same computer**, at an address such as `http://localhost:8080`. Their
  connections were refused.
- **Pi works in the sandbox when npm installed it in your home folder.** The sandbox now lets a tool read its whole npm package.
- **You can sign in to a trial installation at `http://127.0.0.1:3000`.** This address, which the guides gave, ended in the error 403. The
  console now opens at its own address, `http://localhost:3000`.
- **The sandbox can read the certificates that your shell names**, in `SSL_CERT_FILE` for example. Before, every connection of the tool
  failed on such a computer.
- **The coordinates of a drawing, or an identifier, were taken for a card number.** A card number must now also start like one, and have
  the length that its card network uses.
- **A list that could not be loaded says so**, with **Try again**, on every page. Many looked empty, and some forms showed default values that a
  save would have stored.
- **A refused change is shown where you made it.** A switch that is refused goes back to its place.
- **Saving a form no longer undoes what another administrator changed meanwhile** in other fields.
- **Lists longer than a page are whole**: with more than 200 workspaces, profiles, routes or limit requests, some pages counted or offered only the first ones.
- **A person's name, role and access are saved together or not at all.**
- **Clearing a field works.** The description or the icon of a provider, for example, could not be emptied.
- **An alert about a blocked call opens the rule that blocked it.**
- **A blank name is refused everywhere.** A profile, a workspace, a server or an agent could be given one through the API.
- **A key's budget too small to count is refused.** The key would have spent without a limit.
- **A valid invite is no longer called invalid** when the gateway could not read it.
- **CLI sessions: page 2 went back to page 1.**
- **A tool with a name longer than 64 characters works, and so does a name with a special character** such as `read.file`. Many MCP servers
  have such names. The gateway still sends the model another name (`readfile_1a2b3c4d`), but the client now gets back the name it declared.
  Before, it got the changed name and could not run the tool. Two tools with nearly the same name are no longer mixed up. Rules and
  the audit read the name the client declared, also for a blocked tool that the model calls again.
- **A blocked tool with a special character in its name stays blocked in a streamed answer.** When the model called such a tool all the same,
  the gateway changed the name first, and the rule did not recognise it.
- **The gateway corrects a tool name in an answer only when it recognises the tool.** `Read!` still becomes `Read` when the client has a tool
  `Read`. Before, the gateway also changed names it did not know, so a correct call could reach the client under a wrong name.
- **Codex: a call to a tool of a group always names its group.** When an OpenAI model wrote the group and the tool as one name
  (`mcp__crm__find`), the client got that name, which it had not declared.
- **Anthropic: a tool that a system message adds during the conversation** can have a long name or a special character too.
- **Inline AI: a request sent to `/v1/analyze` keeps the names of its tools.** The gateway shortened long names and removed special
  characters. The inline gateway gives the answer to its client itself, so the client got a name it did not know.
- **An argument called `name` reaches the tool as the model wrote it.** In an answer that is not streamed, from an Anthropic or a Gemini
  model, the gateway removed the spaces and the punctuation of such an argument and cut it to 64 characters: `Quarterly report.txt`
  became `Quarterlyreporttxt`.
- **Explore activity: the hours above the timeline are on a 24-hour clock**, in your language. 20:30 was written 08:30.
- **The API page lists only what your gateway answers**: the sign-in by header was on it also when it is switched off.

## [2026.12.91]

### Before you upgrade

- **BREAKING: the dashboards, the alerts and the metrics for your monitoring are new.** Import the new dashboard and the new alert
  rules when you upgrade, and delete the old ones: they read metrics that no longer exist. On Kubernetes, the chart replaces them
  itself where you had enabled them. Dashboards and alerts of your own must use the new names, listed in `docs/monitoring/metrics.json`.
  With Elastic Agent or Metricbeat, set the label `job` as the new Kibana README says: the old way drew each line twice.
  Your audit data and the pages of the console do not change.

### Added

- **The admin console is in French.** Choose the language in the header, or on the sign-in page. Without a choice, the console follows
  the language of your browser, as the portal does: if your browser asks for French first, the console opens in French. Technical words
  such as token, prompt and workspace stay in English. The names and descriptions that the product ships (rules, profiles,
  models, system settings) are still in English, and so are the detailed error messages.
- **Go to a page by its name.** Press Ctrl K (⌘ K on a Mac), or choose **Go to…** in the menu, in the console and in the portal.
- **A request opens beside its list.** Click a request in the audit log, or in **Requests** in the portal: the list, its filters and its
  page stay in place. The arrow keys go to the request before or after. Its own page is one click away.

### Changed

- **One dashboard that says what needs attention.** It replaces the three dashboards for Grafana, and those for Kibana and Zabbix. At the top, the
  alerts that fire now, and twelve tiles with a figure and its limit: a plain tile is healthy, amber means "look today" and red "act
  now". Below, 24 charts show why. The panels and the limits are
  the same in Grafana, Kibana and Zabbix.
- **Fewer alerts, each with a clear action.** An alert on a share of requests also needs a minimum number of failures, so one failed
  request at night wakes nobody. Each alert names the section of the Operator Guide that says
  what to do, and the panel that shows the problem if there is one. There are 35 alerts instead of 49. Three watch something that no alert did: the calls to a provider fail, a background
  job runs but fails each time, and one replica of several does not answer.
- **The standard names of OpenTelemetry** for the calls to AI providers and to MCP tools (`gen_ai_client_…`, `mcp_server_…`): number,
  time, errors, tokens, time to the first piece of an answer. A call is counted for each provider that a request was sent to, so you
  see that a provider fails even when another one answers in its place.
- **Two metrics pages.** `/metrics` has only what the dashboard and the alerts read. The detailed figures for support are on
  `/metrics/debug`, on the same port. Metrics that nobody needed are gone.
- **The console and the portal are more compact and easier to read.** The figures of a dashboard are in one card, with their trend beside
  them. The Overview starts with what needs you, the most serious first. The media dashboard is one table.
- **The filters of a list are on one line.** The others are in **Filters**, and each filter that is set is shown in words, with a button to
  remove it. This includes the filters that a link from a dashboard sets, which were not always shown.
- **The other actions of a profile, an agent or an edge node are in a … menu** at the end of its row.
- **My access in the portal**: click the name of something you do not have to ask for it.
- **My limits in the portal** is a table: one line for each limit, one column for each level.
- **The error messages of the console and the portal are simpler.** They say what happened, then what to do. The error codes of the API
  are the same.
- **The French of the portal uses the usual technical words**: token, prompt, sandbox, guardrail and workspace are no longer translated.
  Numbers, durations and amounts are written the French way.
- **Dates and numbers follow the language of the interface**, not the one of the browser: in English, a date is written the US way.
- **Users dashboard: revoking a key that is no longer used asks for a confirmation**, and shows the error if it fails.

### Fixed

- **Clients → Profiles: Reset is shown only for a profile that a release ships.** On a profile you created, it always failed.
- **Authentication settings: when the settings could not be read, the page showed a form with default values**, and saving it would have
  replaced yours. It now shows the error.
- **A link to one tool call, or to one record of the administration log, opened the whole list.** The list now shows that record alone, and says
  so: click **×** to see the others.
- **MCP request details: the color of a risk follows its level.** Every level had the same color.
- **A list that could not be loaded no longer looks empty**: tenants and automation accounts show the error.
- **Transforms: a program that runs on the response offers the scopes of a response.** It offered those of a request.
- **Activity period: a custom period shows the days you chose.** In some time zones it was one day off.

## [2026.12.90]

### Before you upgrade

- **BREAKING: an expert only reports what it finds.** It no longer keeps a memory from one analysis to the next, and no longer
  proposes transforms, tool rules or field profiles. The upgrade deletes the stored memories and all the proposals, those you
  approved or rejected included; the rules, transforms and field profiles you made from them stay. The **Suggestions** tabs are gone
  from **Transforms** and **Tool Policy**. For the API: the routes of the suggestions and of the experts' memory are gone, and an
  expert accepts only the inputs `session` and `session_cluster` and the outputs `alert` and `session_label`. An expert of your own
  that did nothing but propose now reports alerts. One that read only the tool inventory is switched off. After this
  upgrade you cannot go back to the previous version without a backup.
- **BREAKING: Wipe All Data also deletes the notifications of the organization.**
- **BREAKING: embeddings and other media requests count toward the tokens per minute.** Until now only chat did, although the
  field covered both. If a workspace or a member has a limit of tokens per minute and uses embeddings, a transcription
  priced by tokens or a decision model, check that the limit is high enough: above it, these requests are refused as a chat request
  is, and so are MCP calls until the minute ends. Images, video, and speech priced by characters or seconds have no token count and are not concerned. The questions that the
  guardrail asks itself do not count and are never refused.
- **BREAKING: the tool rules block more calls on credential files.** A tool that moves, copies or deletes such a file is blocked, and
  so is a tool that reads several files at once when one of them is such a file. A whole folder of keys (`~/.ssh`) and the
  credentials of a cloud or a cluster (`~/.kube/config`) are such files too. This is for profiles in **Block** mode; in
  **Observe** the calls are only recorded. A rule that you edited is not changed. In the ready-made profile **No sandbox**, copying a
  file is blocked as moving one is. In **In a sandbox**, a file that is moved or copied to where scheduled tasks and services are
  read is blocked, as writing one there is.
- **BREAKING: MCP access tokens are signed and accepted with ES384 only.** The key set no longer has P-256 keys. If you upgrade
  directly from 2026.12.9 or older, each MCP client renews its token once. A server of your own that verifies these tokens must
  allow `ES384`.
- **BREAKING: an A2A request is refused when its `A2A-Extensions` header holds anything but extension addresses (URIs).** It may name
  at most 32, of at most 512 bytes each. The agent is not contacted. The record of a request lists the addresses.

### Changed

- **The scroll bar is always visible in Safari on macOS**, in the console and the portal, whatever the system's setting for scroll bars.
  In a narrow window, a row of tabs goes on a second line, and the lists of clients and workspaces are no longer cut off.
- **Each tab of Settings has one save.** On **Budget**, **Accounting**, **Proxy**, **Scripts**, **Audit Retention**, **Agent**, **Egress**
  and **System**, a change is stored when you choose **Save**, switches included, and leaving with unsaved changes asks first. Only
  what you changed is sent. A number that cannot work, such as a retention of 0 days, is refused with the reason. **Run Purge Now** and **Wipe All Data** are in a
  card of their own, away from **Save**.
- **The open MCP notification streams of a user end when you disable or delete the user**, within about 30 seconds. The same happens
  when you revoke the key or the token, sign the user out everywhere, or remove their access to the server. Before, a stream stayed open until its client closed it.
- **The MCP document that describes a server no longer has the field `resource_signing_alg_values_supported`.** It is for servers that
  sign their answers, and the gateway does not.
- **An expert that reads groups of sessions no longer reads a session that stands alone.** It compares sessions, so it needs at least
  two of the same key and application in one analysis. This saves one call of the LLM for each such session. It is for **Anomaly**
  and for the experts of your own: one that must also read each session needs the input for one session (`session`).
- **A client that leaves in the middle of an answer is charged for what the model had written by then.** It is an estimate, at about
  four characters per token, and the request is marked **Estimated cost**. Until now only the text of the request was charged, or the
  request was marked **Unpriced**.

### Fixed

- **What an expert finds is no longer lost when its LLM answers in the wrong form.** An answer that described a problem without a level
  was stored as "nothing found". The expert now asks once more. If the LLM's context window is too small to read a session, the
  analysis waits and you get a notification. Before, the session was judged almost unread.
- **An `A2A-Extensions` header sent on several lines reaches the agent whole.** Only the first line did.
- **An answer that failed at the provider without a reason is shown as a failure.** With a model used through the Responses API and a
  client of another API, the client was told to run the tools of the failed answer.
- **A tool with a long name works when its server is declared as a group**, as Codex does. When the name of the server and the name of
  the tool were over 64 characters together, the client received a call to a tool that it did not know.
- **A period chosen while a page refreshes no longer shows the old figures.** The page shows that it is loading until the figures of
  the new period arrive.
- **A client that names itself `_none` is counted as a client without a name.** The usage breakdown and the app filter now agree on
  it.
- **Linked sessions no longer disappear from the session list.** A link that would make a session its own ancestor is now refused.
  Links stored before this release are not changed.

## [2026.12.89]

### Before you upgrade

**You cannot go back to an earlier release after this upgrade**: it is refused. Take a backup first.

**BREAKING: the guardrail and the experts are now two separate things.** The guardrail reads texts while a request passes. An
expert reads a session after it is finished. The upgrade moves what you have, and each text is checked as before:

- An expert that read messages, tool results or tool calls is now a **detector** of the guardrail, a question with the same
  words, on the same texts. It keeps its results.
- Each profile keeps its modes and locks. They are now set for each detector on each text.
- **The sensitivity of a classifier is no longer in the profile, and what you had is not kept.** Each classifier has one number,
  from which a text is a problem. All start at 0.90, the former **Medium**. If you used **Low** or **High**, open **Guardrail →
  Definitions** after the upgrade and set it there. Personal information keeps its sensitivity in the profile.
- **Each answer of a question has its own number, and answers are no longer added up.** A question with one answer that is a
  problem works as before. If several options or levels were marked, each now has the number that the question had. Lower these
  numbers, or the question finds less: two answers at 0.45 each no longer make 0.90.
- **Notify on Detection** and **Spotlight Fetched Content** were for the whole organization. They are now set for each detector
  on each text: **Notify**, and **Tell the model it is a web page**.

**If you use the admin API**, change your scripts:

- `/api/v1/admin/detectors` holds classifiers and questions. There is no default detector any more, and no `set-default` action.
- `PATCH /api/v1/admin/profiles/{id}/guardrail` takes a list of `checks`, one for each detector on each text.
- `/api/v1/admin/settings/guardrail` holds only the default decision model of the guardrail.
- What the detectors found is at `/api/v1/admin/detector-results`.
- A question has no `flag_from` and no `counts`. Each answer that is a problem has a `problem_from`: on `answer` for yes or no, on
  an option or on a level for the others. A level is an object with a `text`.
- A check of a guardrail profile has no `threshold`. A classifier has a `problem_from`, and no `uses_threshold`.
- In results, `answer` names the answer that decided, and `flag_from` is `null` where there is no limit.
- **BREAKING (admin and portal API):** the lists of requests and sessions take fewer filters, and links with the old ones no
  longer filter:

  | Removed | Use |
  |---|---|
  | `sandboxed=true`, `sandboxed=false` | `badges=sandbox`, `badges=!sandbox` |
  | `cache=hit` | `badges=cache_hit` |
  | `has_guardrail=true` | `badges=guardrail,guardrail_error`, or `detector_result=flagged` in the admin API |


### Added

- **One list of detectors.** Under **Guardrail → Definitions** you make a classifier or a question to a decision model, and give
  it a name. Then you add it to the texts that it must read, in a profile. Several detectors can read the same text, and each
  has its own mode, level and lock.
- **You see every possible answer of a question, and what each one does.** A question has one of three kinds of answers:
  **Yes / No**, **A list** or **A scale**. One table shows the answers, which are a problem, and from which number. It is the same
  for a detector and for an expert. A result names the answer: "legal: 0.50 (a problem from 0.45)".
- **You choose the level of what a detector finds**, Major or Minor, for each text. Before, a prompt injection was always
  Major and personal information always Minor. They still start there.
- **A notification for each detector.** Turn on **Notify** where you want it. The notification names the detector.
- **Dashboard → Guardrail** shows what each detector found, blocked or could not check. Every number opens its requests. For
  classifiers and personal information, the figures start at this upgrade.
- **The filter Found by** in **Audit Log** and **Sessions**. In Audit Log it lists the requests in which a detector found
  something, in Sessions the sessions in which an expert did. Choose one, or any of them.
- **You can filter by a badge that is not there.** In **Badges**, click once for the rows with a badge, twice for the rows
  without it. In the API, write `!` before the badge: `badges=!cache_hit`.
- **Decision models are recognised on llama.cpp and llama-swap servers.** A model sync sets **Decision model (System One)**
  on them, so an administrator no longer has to. A protocol already set on a model is never changed: if a decision model on
  such a server still shows **Chat Completions**, set its protocol once by hand. Other servers do not say at which address
  their decision models answer, so nothing changes for them.
  **Before you upgrade:** if you also chat with a decision model of such a server, set its protocol to **Chat Completions**.
  Otherwise the next sync makes it a decision model, and its chat requests are refused.

### Changed

- **Fewer filters in Audit Log and Sessions, and in the portal:**
  - **Found** replaces **Level** and **Action**. **Not blocked** means: found, but let through.
  - **Sandbox** is a badge, on each request sent from a sandbox and in **Badges**. The separate filter is gone.
  - **API key**, **Cache** and **Cache mode** show only when you come from a number of a dashboard.
  - **Guardrail** is no longer in **Badges**: **Found** and **Found by** say it.
- **Two badges have a clearer name:** **Not Cached** is now **Answer not saved**, and **Not applied** is now **Would change**.
- **Dashboard → Experts** shows finished sessions only.
- **The guardrail has its own default decision model**, in **Guardrail → Definitions**. The upgrade copies the one that your
  experts use.
- **A new organization** has the question **Outside the request?** ready in the guardrail. No profile uses it until you add it.
- **The form of a new expert** no longer offers a ready-made one.

### Fixed

- **Saving a model without touching its protocol no longer fixes the protocol on it.** The model keeps following its
  server's, and its editor says so: **Same as the server**.

## [2026.12.88]

### Before you upgrade

**BREAKING: an installation on 2026.12.86 or earlier must upgrade to 2026.12.87 first.** Releases are now signed by this
repository's GitHub workflow alone, which 2026.12.87 is the first to trust: an earlier installation refuses this one, and
nothing changes on it. On 2026.12.87, there is nothing to do.

**With the OpenTofu package or stowage-deploy:** install the Stowage provider 0.22.0 (was 0.21.0), and give
`release_public_key_files` the workflow's identity file that the Operator Guide prints. stowage-deploy must be 0.10.0 or
later, with that file named in `RELEASE_PUBLIC_KEY_FILES`.

### Security

- **No release key exists any more.** A release is signed by the identity GitHub gives the release workflow, so there is no
  key that could be copied to sign a false one. The Operator Guide shows how to check a release by hand.

### Changed

- The OpenTofu package uses the Stowage provider 0.22.0 and the VM module 0.9.0.

## [2026.12.87]

### Changed

- **Releases are built and published by this repository's GitHub workflow,** and signed by it as well as by the release
  key. An installation on this release trusts both. Later releases will be signed by the workflow alone: an installation on
  an earlier release then upgrades to this one first.

## [2026.12.86]

### Changed

- The catalogs are up to date: the prices of the models, the MCP servers, the local MCP servers and the skills. A price
  that you changed yourself stays.
- Built with Stowage 0.76.1 (was 0.76.0).

## [2026.12.85]

### Before you upgrade

**BREAKING: decision models have been reworked, and are now used through experts.** This version is not compatible with the
earlier setup, and nothing of it is converted. If you do not use decision models, there is nothing to do.

- **BREAKING: the earlier setup of decision models is deleted.** The upgrade removes the detectors of the type **Decision
  model**, your **Questions**, the guardrail checks that ask them, the experts that ask a question about each session, and
  their answers. Your other detectors, checks and experts stay.
- **BREAKING: a question in Enforce stops protecting** until you set it up again:
  1. Write down your questions and their limits **before** the upgrade.
  2. Under **Gateways → LLM**, add the decision model as a server, and give the **Agent** workspace access to it.
  3. Under **Experts**, choose the default decision model, and write each question as an expert.
  4. Choose the expert in a guardrail profile, or in an expert profile for finished sessions.
- **BREAKING: a decision model no longer looks for prompt injections in the check Prompt injection.** A check that chose one
  now asks the default detector. With no default detector, its texts are not read.
- **BREAKING: a decision model on a private address needs a new permission.** The platform administrator adds the address
  to the internal addresses allowed for LLM servers. The permission for extensions no longer covers it.
- **BREAKING: there is no way back to the previous version without a backup.** `ssai-stow rollback` refuses it and says so.
  To go back, restore the backup taken before the upgrade.
- **BREAKING (admin API):** `/api/v1/admin/questions`, `/api/v1/admin/session-answers/actions/try`, the detector protocol
  `decision`, the check kind `question:<id>` and the field `session_question` of an expert are gone.
- **BREAKING (admin and portal API):** the filter `alert_level` of the session lists is now `level` (`major`, `minor` or
  `any`) and `blocked`. Rows and sessions carry `finding`, with a level and whether it was stopped. The rows of a session
  list no longer carry `alert_level`, `alert_expert_axis` and `alert_note`; one session's own page does. A parent session has
  `sub_agent_finding` in place of `sub_agent_alert`. The experts dashboard gives `found` in place of `total_alerts`.
- **Requests and sessions from before this version have no level.** They show no **Major**, **Minor** or **Blocked** badge,
  and the new filters do not list them. Open one to see what the guardrail and the rules did.

### Added

- **Experts that give a score.** Write a question in plain words, and a decision model answers it with a number from 0 to
  1. You choose from which number the answer is flagged. An expert reads finished sessions, tool calls, or texts such as
  user messages and tool results.
- **Two experts are ready to use.** **Outside the request?** flags a tool call that goes beyond what the user asked for or
  allowed. **Task done?** flags a session where the agent did not do what the user asked.
- **A decision model is set up like any other model.** Add it as a server, give it to workspaces, and set its price. Your
  own programs can ask it too, at `/v1/systemone`. Each call is in the audit log, under the new kind **Decision**.
- **See what the experts did.** **Dashboard → Experts** counts what each one checked and flagged, and each number opens
  the list behind it.
- **One badge says if something needs you.** Requests and sessions show **Major**, **Minor** or **Blocked**, whatever found
  it: a detector, an expert or a tool rule. Open one, and **What was found** lists each finding with a link to the exact
  place.
- **Flag a session yourself.** An administrator can mark a session as major or minor, with a note. A flag never hides what
  a check found. The export rule **An expert raises an alert** sends a flagged session too, unless the rule names experts.
- **New filters**: **Level** and **Action** in **Sessions** and **Audit Log**, and **Sandbox** in **Audit Log**: in a
  sandbox, or outside one.

### Changed

- **A request opens on its own page, like a session.** One click on a row of the **Audit Log**, or of **Requests** in the
  portal, shows its data, what was found in it, and its content. The button **View Content** is gone. The arrow at the top
  goes back to the list with your filters. Old links to a request lead to its page.
- **The guardrail has its own setup page.** The detectors and the alert switches moved from **Settings** to
  **Governance → Guardrail → Setup**. Old links lead there.
- **One badge replaces several.** **Guardrail**, **Tool Blocked**, **Session Alert** and similar badges are now the one
  word above. Their details are one click away.
- **The badge "Sandbox not confirmed" is gone.** A request from a sandbox says so. Use the filter **Sandbox** to list the
  others.
- **Guardrail checks and tool policy profiles now say "Block" where they said "Enforce".** What it does is the same.
- **The dashboard of the experts starts with what matters**: what was found, and in which session.
- **The model that analyses sessions is now called "Default LLM".** You choose it beside the default decision model, under
  **Experts → Definitions**. Before, it was the "judge model" of a profile.
- **An expert that a profile uses cannot be deleted or switched off.** The message names the profile.
- **An expert needs a model before a profile can use it.** It uses its own model, or the default decision model.

### Fixed

- **The Overview names the tool rule that blocked the most calls.** The figure showed no name before.
- **An inline gateway is told to block a text that could not be checked**, when the check is set to block it and the gateway
  cannot change the request. Before, the answer was "flag", and the text could go through.

## [2026.12.84]

### Changed

- **BREAKING: a workspace has no access level any more.** The card at the top of its **Access** tab is gone, with **By the
  user**, **Balanced** and **By request**. A level changed several settings at once, and other workspaces with them. You
  now set each one where it lives: skills and local MCP servers in the **Skills & local MCP** profile; network profiles,
  personal API keys and AI clients in the **Portal & clients** profile; LLM providers and MCP servers in the workspace.
  Your settings and grants do not change. The API `/api/v1/admin/workspaces/{id}/access-level` is removed.
- **See the ones used**, the list of the network profiles that developers made and used, is now in the **Portal & clients**
  profile, tab **Sandbox**. It lists those of every workspace.
- **A profile page names the workspaces that a change reaches**, for **Portal & clients** and **Skills & local MCP**. A
  workspace on the Default profile now has a link that opens it. The texts beside these settings are shorter and clearer.

### Fixed

- **Reset to seed** of a **Skills & local MCP** profile described what a **Portal & clients** profile resets. It now says
  what it does: it removes what the profile approves, and puts both modes back to Guided.

## [2026.12.83]

### Changed

- **`ssai` trusts a gateway's private certificate authority for that gateway only.** Before, the authority of one
  gateway was trusted for every gateway you use. If `ssai` now says that a gateway's certificate is not trusted, run that
  gateway's installer again, from the address you sign in at. This can happen when you installed from the gateway's API
  address and sign in at its portal address (check your CI jobs), or when you copied the certificate into `gateway-ca.d`
  by hand under another name.

- **Explore activity shows the content of a request as soon as you open it.** The "View Content" and "View Session"
  buttons are gone from that page. The content starts with what this request added; what was sent before it is folded in
  one line. **Conversation**, at the top of the same pane, shows the session: it now opens at the
  turn of the request you selected, marks it, and follows you when you select another request.
- **Explore activity points out what matters.** Small marks show the requests where a guardrail or a rule did something,
  and the sessions with an alert. Buttons with a count (Failed for good, Guardrail, Policy & tools, Alert) keep only those
  requests, with the rest of the timeline faded around them, and two arrows go from one to the next. They replace "Only
  failed for good". Members see an alert only where their workspace shows alerts.
- **Explore activity opens from the Sessions list:** a small compass at the end of each session, so you do not have to
  open the session first. It replaces the links inside a session, at the top and on every turn. An open request in the
  audit log keeps its own.
- Built with Stowage 0.76.0 (was 0.75.0).

### Fixed

- **A change in one organization no longer waits for another one that keeps changing.** On an install with many large
  organizations, a revoked key or a new rule could reach the gateways late, for as long as the other one was busy.
- **The console no longer reads its workspace and profile lists again** each time a page changes its own address, such as
  when you choose a filter or open a request in Explore activity.
- **Two `ssai sync` at the same time no longer leave a tool with a key that `ssai` does not know.** The second one waits,
  then asks you to run it again.
- **The sandbox keeps keys unreadable when they are reached through a link.** On macOS, a run in the folder that
  `~/.ssh` links to can no longer rename the keys to read them. On Linux and FreeBSD, a `~/.ssh/config` or
  `~/.ssh/known_hosts` that links to a key is not given to the tool. On macOS, a run inside a Node version manager's
  folder can no longer rename a folder to read the registry token in it.
- **The response cache can answer a conversation that holds Gemini tool calls.** The gateway gives such a call an id when
  Gemini sends none, and that id made each conversation look different, so a stored answer was never used again.
- **Screen readers now read the options of a drop-down list** as you move in it with the keyboard, in the console and the
  portal.
- **Windows: `ssai sandbox revoke` leaves a shared folder only the access that your other projects need.** Before, all
  the access of the revoked project stayed there.
- **Windows: a folder that a tool closed in the sandbox's copy of your OpenCode configuration is opened again** by the
  next run, by `ssai sandbox revoke` and by `ssai sandbox uninstall`.
- **Windows: `ssai run opencode` refuses to keep that copy outside your profile,** where other people could read it. This
  happens when `XDG_CONFIG_HOME` names such a folder. The message says what to do, in order: revoke first, then move.
- **Kubernetes: the PostgreSQL that the chart can install for an evaluation is protected like the other pods.** Its root
  file system is read-only and it gets no Kubernetes token. The pod restarts once when you upgrade.
- **Zabbix: the alert for an old configuration now also opens for a gateway that restarts again and again** and never gets
  its configuration. Import the template again to get this change.

## [2026.12.82]

### Changed

- **A learned folder is writable only if the tool changed it.** `ssai run --sandbox learn` (Linux) now lets later runs
  only read what the tool only read. A list that an older `ssai` made stays as it is: to correct it, delete
  `~/.config/streamscopeai/sandbox-profile.json` and learn again.
- **Console accounts follow a change of provider, as portal accounts do.** After you change the **Issuer URL** or the
  **Client ID**, an administrator's next sign-in links the account again by its verified address, if the person is in
  your **Admin Group** or **Read-only Group**. Before such a change, remove the accounts of people who left.

### Fixed

- **A new Client ID no longer locks administrators of your Admin Group out of the console** at a provider that gives
  each person a new identifier for each client, such as Microsoft Entra ID.
- **A tool's first run in the Linux sandbox can save its data** when its folder, such as `~/.claude`, does not exist yet.
- **Learning works in a home folder that is reached through a link** (Linux). `ssai run --sandbox learn` missed files that
  a tool named from inside such a folder.
- **Windows: when one `ssai run` is killed, another one no longer stops with it.**
- **Windows: `curl.exe` works in the sandbox with every site that your workspace allows.** It failed on some of them
  with `CRYPT_E_REVOCATION_OFFLINE`.
- **The portal in French: the Automation card, the dialog that shows a new key, the Copy buttons and a repeated access
  request are no longer in English.**

## [2026.12.81]

### Changed

- **One page for your access.** In the portal, **My access** now holds everything: what you have in the workspace, one
  **Ask for access** button, and the answers to your requests. The form asks what you need, then which one. The
  **Access requests** page of the portal is gone, and its address leads to **My access**.
- **Members see the names of what they can ask for.** **My access** names the models, MCP servers and AI clients that
  the workspace does not have, and members choose from a list. This is now on in every **Portal & clients** profile,
  existing ones included. If a name must stay private, turn off **Name what members can ask for** in the profile.
- **The portal's menu has a new order**: **Activity**, then **Set up**, which begins with **My access**.
- **Codex's own texts are shown as cards in a session.** Its environment, the project's instructions and its compaction
  no longer look like messages that the user typed.
- **Crush is set up with its current settings.** Crush no longer rewrites the file that `ssai` writes, and it offers the
  choice of thinking only where the gateway leaves that choice to the client. Run `ssai sync` to get the new file.

### Removed

- **The portal's Home no longer says that an `ssai` is out of date.** The line could name a computer that was already
  updated. `ssai` updates itself, or tells you when it must be updated.

### Fixed

- **An MCP server added from the catalog shows at once** on the other tabs of the page. Before, you had to reload it.
- **The settings of a Portal & clients profile have space between them.**
- **A Codex conversation that goes on after a compaction is linked to the one before it.**

## [2026.12.80]

### Changed

- **The conversation experts read long sessions better.** When a session is longer than the judge model can read, an
  expert now starts with what tells most: the last answer, the user's requests, the tool calls a rule refused and the
  errors the client reported. The rest of the space goes to other events, spread over the whole session. Before, the
  choice did not look at what an event said, so a deployment that failed in the middle of a long session could be missed.
- **The expert is told what it does not see.** A long output keeps its start and its end, and the expert is told how much
  was left out. An expert reads about as much of a long session as before, so its cost stays about the same.

## [2026.12.79]

### Added

- **An access level for each workspace.** It says how much developers do without you: **By the user**, **Balanced** or
  **By request**. Choose it at the top of the workspace's **Access** tab. The dialog shows each setting that changes, what
  stops working, and the other workspaces that get the same change. Nothing changes until you choose: your workspaces keep
  their settings, and the card reads the level from them.
- **A workspace without personal API keys.** A new switch of the **Portal & clients** profile, part of **By request**:
  nobody makes an API key in the portal, and `ssai` obtains the keys that the tools need. It needs **Ask for the sandbox**
  at **Enforce**. The keys that people made before are listed, and you can revoke them together.
- **Developers can ask for more things.** A model, an MCP server of the gateway, an AI client, a network profile for the
  whole team, another limit, or a key for a program. They ask in the portal, or with `ssai request model`, `server`,
  `client`, `network-profile`, `limit` and `key`. You answer under **Governance → Access requests**.
- **A manager can answer for limits.** The members' requests for a limit are on **Members & limits** in the portal. A
  manager gives at most what the whole workspace has, and never answers for themselves or another manager.
- **A key for a program, without sending it to anyone.** Your approval makes the service account. The developer takes its
  key in the portal, once. You never see it.
- **My access, a new page of the portal, and `ssai access`.** They show what a developer has in a workspace, what they do
  alone, and how to ask for the rest. What the workspace does not have is named only if you turn on **Name what members
  can ask for**.
- **You see the network profiles that developers make.** When a run uses one that opens more than the workspace's, `ssai`
  sends its name and the destinations it opens to the audit trail, and tells the developer. It is on at the start: turn it
  off with **Show me the network profiles developers make**.

### Changed

- **A refusal says how to ask.** A model or an MCP server that the workspace does not have, and a member's own limit, now
  end their message with the `ssai request` command. Status and error codes do not change.
- **The portal's menu is in a new order**: Home, Access, Set up, Activity, Team.
- **`ssai` 2026.12.78 keeps working.** The new commands, and the report of network profiles, need this version.

## [2026.12.78]

### Added

- **Skills and local MCP servers are trusted per workspace.** The new page **Governance → Skills & local MCP** holds
  profiles, one for each workspace. A profile has a mode for skills and one for local MCP servers. **Open** says nothing.
  **Guided**, the default, names what nobody approved. **Locked** starts the tool only with what is approved. An approved
  skill or server is **Available** to the developers, or **Installed for everyone**.
- **A library of skills and a library of local MCP servers.** They propose 25 much used public skills and 25 widely used
  servers. None is approved in advance: read a skill file by file, or the command a server starts, then approve it. Add
  your own skills from GitHub or as a ZIP, and your own servers by their command.
- **`ssai run` checks before it starts a tool.** It compares the skills and local MCP servers the tool would load with the
  workspace's profile, in every sandbox and on every system. What is blocked stops the tool in every mode.
- **`ssai skills` and `ssai mcp`** list what your tools load here and how each one stands. `trust` accepts one for
  yourself, where the workspace allows it. `ssai skills add` installs an approved skill.
- **Developers can ask for access.** `ssai request network`, `ssai request skill` and `ssai request mcp` send a request to
  the administrators. They answer under **Governance → Access requests**, and an approval changes the profile at once.
  `ssai run` and `ssai sync` tell the developer once when a request is answered, and the portal's Home shows it until they
  have seen it. A refused destination now names the `ssai request network` command, also in `ssai network check` and with
  a network profile of their own.

### Changed

- **Local MCP servers moved to Governance → Skills & local MCP → MCP library.** Gateways → MCP now shows only the servers
  at an address.
- **BREAKING (admin and portal API):** local MCP servers have their own addresses. `/api/v1/admin/mcp/local-servers` is now
  `/api/v1/admin/local-mcp-servers`, and `/api/v1/portal/mcp/local-servers` is now `/api/v1/portal/local-mcp-servers`. To add
  a package of the catalog, send `from` (`entry_id`, `package_index`) to `POST /api/v1/admin/local-mcp-servers`.
  `/mcp/catalog/{id}/actions/adopt` now adopts only a server at an address: `package_index`, `name`, `description` and
  `launch` are refused there with HTTP 422, and its answer has no `local_server_id`. Workspace grants of local servers are
  gone: send `profiles` when you add a server, or approve it in a profile.
- **BREAKING: the local MCP servers of a workspace now come from its Skills & local MCP profile.** Earlier grants are not
  carried over. Until you approve the servers in a profile, the next `ssai sync` removes them from the developers' tools.
- **BREAKING: there is no way back to the previous version without a backup.** The old grants are deleted from the database,
  and the previous version needs them. `ssai-stow rollback` refuses it and says so. To go back, restore the backup taken
  before the upgrade.
- **BREAKING (`ssai`): every `ssai` must update to this version.** An older one is refused, and says how to update.

### Fixed

- **The MCP catalog shows an entry's warning.** Before, the console did not display it.
- **On macOS, a sandboxed tool that opened many connections at once kept its network.** Before, about a hundred
  connections at the same moment could cut the tool off until the run ended.

### Security

- **`ssai run` refuses a project folder that holds the files of `ssai`**, such as `~/.config` on Linux. A tool started there
  could read your sign-in and change what you trust. Start the tool in the folder you work on instead.
- **`ssai run --sandbox learn` no longer opens the folders of your other AI tools (Linux).** A tool that only read
  `~/.agents` or `~/.claude` in a learning run could write there in every later sandboxed run. Such folders are no longer
  recorded, and those recorded before are no longer used.
- **On Windows, a file in the project can no longer stand in for a program a tool starts by name.** Before, `cmd` ran an
  `npx.cmd` in the current folder instead of the real `npx`. In a run and in `ssai sandbox exec`, write `.\build.bat` to
  start a script of the project, not `build.bat`.

## [2026.12.77]

### Added

- **The route list shows which model each client gets.** A badge such as `*:default` or `codex:fast` marks each alias
  that a generated config names, and for which setting.
- **An alert when an audit row is lost.** `streamscope_admin_audit_rows_lost_total` counts the audit rows of the console
  and the portal that could not be stored, and the alert `StreamscopeAuditRowsLost` is in the published rules, with its
  section in the Operator Guide.

### Changed

- **A new client setup speaks the protocol that fits its models.** On a provider whose default or plan model is a Claude
  model, `ssai provision` and the Quickstart write the **Native Anthropic** variant, so extended thinking and prompt
  caching work. An existing setup keeps its variant.
- The badge **Outside the sandbox** is now **Sandbox not confirmed**: it also marks a sandboxed run whose tool did not
  send the key of the run. A session's page shows its run and this badge too.
- **Model prices and the model list are up to date**, with Claude Opus 5.6 and Sonnet 5.6. Google doubles the prices of
  Gemini 3.6, 3.7 and 3.8 Flash on 1 January 2027; they are already in the list at the new price.

### Fixed

- **Many requests at once no longer block the console and the portal.** Some requests held one database connection while
  they waited for a second one. About twenty of them at the same moment stopped everything for five seconds, and then
  they failed. A request also no longer holds one while it waits for a provider, an MCP server or an agent to answer.
- **Many sign-ins at once no longer slow every other page.** On a small server, the check of each password stopped all
  other work of the admin API for a moment.
- **The limit of failed sign-ins also holds for guesses sent at the same moment.** It was checked before the password only,
  so many guesses sent together could all be tried.
- **A change keeps its audit row when the database is slow.** A row that could not start to be written within half a second
  was lost. Now it is written again until the database answers, for up to one minute.
- **`ssai run` sees a change of the sandbox setting at the next start**, not up to an hour later. When the tool's
  configuration is too old to send the key of the run, `ssai run` says so and names the command that repairs it.
- **`ssai run` no longer goes on with another account.** When the sign-in had expired and the browser was signed in as
  someone else, the run took that account and lost its workspace. Now it says which account it needs.
- **`ssai run codex` works on Linux and macOS without extra options.** Codex's own sandbox cannot start inside ours, so
  it is turned off there, as it was on Windows. Ours confines Codex.
- `ssai status | head`, and any other command whose reader stops early, no longer ends with an error.
- **A guardrail finding is marked where it was found**, and no longer in other text of the conversation.
- **Better IPv6 findings.** A hardware address or a key fingerprint is no longer taken for an IPv6 address, and an
  address in its short form (`2001:db8::1`) is found.

## [2026.12.76]

### Changed

- **The gateway and the command-line tools are built with the current Rust and newer libraries**, and the images are on
  Alpine 3.25. The database has a new image too. PostgreSQL stays on version 18: your data is not converted.
- **Opening an AI client and closing it again no longer makes a row in Sessions.** Inside `ssai run`, a client that only
  connected to an MCP server and listed its tools had a row "tools only, no conversation". Now a run is in Sessions once
  it talks to a model or uses a tool, a resource or a prompt. The requests of the connection are still in the Audit Log.
- The setting `MCP_LEGACY_SSE_ABANDONED_TTL_SECS` is gone: nothing needs it.

### Fixed

- **An MCP server that lists its tools in pages now shows all of them.** The gateway read the first page only, so the
  other tools were missing from the client's list, from `search` and from the **Test** button, and nothing said so. The
  same is fixed for prompts, resources and resource templates. When a server has more than the gateway can read,
  `search` says it.
- **MCP servers with the old SSE transport.** Two conversations of one user could get each other's answer when they
  called the server at the same moment. A server that asks for the complete MCP handshake refused every call. After the
  connection was lost, or on a second virtual server of the same server, calls could fail too. When an administrator
  moved a server to another address, open connections stayed on the old address and got the new credentials; now the
  server is called at its new address.
- **MCP servers that wait for the complete handshake, with a client of the older protocol.** No server heard that the
  handshake was complete, so one that waits for it refused every request and its tools were missing. Now every server
  behind the address hears it.
- **Many calls at the same moment to one MCP server** no longer open a new connection for most of them. At a very high rate
  the gateway could run out of network ports, and calls failed with "upstream transport error". `UPSTREAM_POOL_MAX_IDLE` now
  applies to MCP servers and agents too.

### Security

- **The log no longer holds the full address of an MCP server when a connection fails.** An address such as
  `https://mcp.example.com/sse?api_key=...` was written with its key by the gateway, by the **Test** button and by the
  discovery of a sign-in. The log now names the host at most. If one of your servers has a credential in its address,
  replace that credential when others can read your old logs.
- **The database image has fewer known vulnerabilities**: of the 16 of high or critical severity that a scan found, 10 remain.

## [2026.12.75]

### Added

- **An expert can ask one question about each finished session.** For example: "Did the agent do what the user asked?". A
  small decision model reads the session and answers with a probability, and you choose from which number the session is
  flagged, with an alert if you want one. Under **Experts → Definitions**, press **Ask a question**, choose one of your
  questions and a decision model, and try it on a session before you save. The answer is on the page of the session, and
  **Answers** on the expert's card counts the results. A session that was read only in part is never shown as clean. When
  the model is away, or fails on a session, that session waits and is asked about again. We have not measured how often a model is wrong.
- **A question to start from**, for whole sessions, in the window of a new question.
- **Admin API:** `/api/v1/admin/session-answers`, with `summary` and `actions/try`. An expert has a new field
  `session_question`. In `used_by` of a detector or a question, an expert is `session_expert`.

### Fixed

- **An expert no longer judges a session that it could not read.** When the database failed during the read, the expert
  got an empty session and passed it. The session is now read again in the next cycle.
- **A text that is too long for a decision model on a llama.cpp server is seen as too long.** Before, the guardrail took the
  answer of that server for a failure.
- **In the console, Escape closes a dialog again after a refused save.** The console asks first when there are unsaved edits.
- **A change to an expert shows its values before and after** in the admin audit log.

## [2026.12.74]

### Added

- **The guardrail can check what is sent to tools.** The new check **Tool-call arguments**, under **Personal
  information**, reads what a model sends to an MCP server before the server gets it. **Observe** records a payment card,
  an IBAN or a national identity number. **Enforce** refuses the call: the model reads why and can ask the user. Nothing
  is masked. A number counts only when a word near it says what it is. The check is off until you turn it on.
- **The guardrail can use several detectors, and each check can choose its own.** Until now, one classifier read every
  text for prompt injection. An organization can now add up to 20 detectors under **Settings → Guardrail**, each with a
  name, an address, a credential and limits. One is the default. On the page of a guardrail profile, a check can ask
  another one: for example your own detector for messages, and a hosted one for web pages. A lock on the Default profile
  also fixes the detector. A detector that a check uses cannot be deleted. A session names the detector beside what it found.
- **The guardrail can look for what your organization does not want.** Under **Settings → Guardrail**, write a question in
  plain words, for example "Does this text ask for legal advice?". A decision model answers it with a probability, and you
  can try it on a sample before you save it. The answer is yes or no, one of several options, or one of several levels.
  The new tab **Questions** of a guardrail profile says where each question is asked, of which model, and from which
  probability its answer is a finding. Every question is Off until you turn it on. Start with **Observe**: a model can be
  wrong, and we have not yet measured how often.
- **A new type of detector, Decision model**, for a service that answers questions about a text (`POST /v1/systemone`).
  Its API key is optional. It can also look for prompt injections, when a check chooses it.
- **A detector can name a model**, for an address that serves several.
- **Admin API:** `/api/v1/admin/detectors` and `/api/v1/admin/questions`, each with `actions/test`. In a guardrail profile,
  the `kind` of a check can be `question:<id>`, and a step of a decision model has `flag_from`.

### Changed

- **After the upgrade, nothing changes until you choose.** Your classifier becomes the default detector, with the name
  "Classifier", its credential and its limits. After a rollback to the previous version, its checks go on with the default
  detector, and the questions stay in the database and are not asked. If you change the classifier's address or credential
  after a rollback, enter the change again after the next upgrade: the upgrade does not copy it.
- **BREAKING (admin API):** `GET` and `PATCH /api/v1/admin/settings/guardrail` now have only `spotlight` and
  `notify_on_detection`. The classifier's fields and `/settings/guardrail/actions/test` are gone: use
  `/api/v1/admin/detectors` and `/api/v1/admin/detectors/{id}/actions/test`. A field that is gone is refused with HTTP 422.
  Moving a detector to another host or type now needs its credential in the same request
  (`stored_secret_reentry_required`). An address with a user name or a password in it is refused: use the credential.
- **BREAKING: `ssai run` refuses your home folder**, and any folder that contains it, on every system and with `--sandbox off`
  too. Go into your project's folder first. `ssai provision --local`, the `ssai network` commands about a run, and
  `ssai sandbox exec` for a container sandbox refuse it too.
  Tools you had set up with your home folder as their project still work, but they are no longer updated, and `ssai` says so:
  set them up again with `ssai provision --global`.
- **`ssai sync` in a project now updates the project's tools and your global tools.** Each of the two uses the gateway it was
  set up for. If one place fails, the other is still updated. In a CI job, or with `STREAMSCOPE_GATEWAY_KEY` set, only the
  project's tools are updated, as before.
- `ssai status`, `ssai forget` and `ssai restore` also cover both. `ssai restore` undoes the latest run in both places; with
  `--global`, only the global part.
- **With "Search and call", a search no longer hides tools.** After the best matches, it names the other tools that match, and
  says how many are left when there are too many. A server's name lists all its tools. A tool's exact name shows its
  parameters. A search such as "list my repositories" also finds a tool that calls it a search.
- **Tool rules read a call made through "Search and call" as the tool it runs**, already in the model's answer. The same is
  true of Qwen Code's own `tool_call`.
- **More client tools are recognized**, so the shipped rules act on them. They are mostly tools of Crush, Gemini CLI, Qwen Code,
  Goose, Continue, OpenCode, Mistral Vibe and Codex that search, fetch a page or start another agent. The rules on cloud
  metadata addresses and on public paste sites now also cover tools that download a file, open an image from an address
  or send an agent to a page.
- **The page of a workspace saves in one way.** Each card has its own **Save** and **Discard**, and a refused value stays on
  the screen with the reason. A yes or no inside a form is now a checkbox and waits for **Save**; a switch is saved at once.
- **Every switch looks and works the same**, and is locked until its change is stored.
- **A question before you delete** a route, a forwarded path, an expert or a transform program names what you delete.
- **Leaving a page with changes that are not saved** asks in the same way in the expert and export profiles.
- A date shows its year when it is not the current year.
- Buttons that open a part of a page, search boxes and switches have a name and a state for screen readers.

### Fixed

- A payment card number followed by its expiry date or its security code was neither recorded nor masked. It now is.
- **The audit log could keep a secret in the reason of a refused request**, for example a password sent as a number: the
  error message repeated the value. It is now masked there, as it already was in the request.
- **A session showed the same answer twice** for some clients: each tool call of Codex, and each answer of Gemini CLI.
- A ready-made tool profile no longer offers **Set as default**, which the server always refused.

## [2026.12.73]

### Added

- **A tool rule can ask the user first.** With the new action **Ask**, an MCP tool that is useful but should not run unseen,
  such as one that sends a message, waits for its user. Their own AI client shows the tool and its arguments, and the call runs
  only if they choose **Allow once**.
  - An approval is for one call: this user, this tool, these arguments, for 10 minutes. A block rule still wins, and a rewrite is
    applied before the question.
  - It works for the MCP servers behind the gateway, **Search and call** included, with a client that supports MCP `2026-07-28` and its
    form questions. Any other matching call is blocked: a tool the client runs itself, a program, a client that cannot ask.
  - An ask rule takes no model filter, no app filter and no **Only outside the sandbox**: a call to an MCP server does not always
    say these things.
  - The audit log shows each question and how it ended, with a badge such as **User approved** or **User refused**.
  - No built-in rule asks. The Admin Guide shows how to add one, and the Portal Guide what the user sees.

### Fixed

- **A call to an MCP server that a rule rewrites can now answer the server's own question.** With a server of an older MCP version,
  the answer was refused, and the call could not finish.

## [2026.12.72]

### Changed

- **BREAKING (CLI): `ssai` uses the record of a project only when it wrote that record on this computer.** The record
  (`.streamscopeai/manifest.json` in the project) says which gateway, workspace and addresses the tools of the project use.
  A tool or a downloaded project could change it. Now `ssai` stops and says so. This concerns a tool that you set up **in a
  project**, not one set up for your whole account.
  - After you update `ssai`, run `ssai provision` once in each such project. Do the same after you move or copy a project.
  - `ssai restore` in a project refuses a backup that an older `ssai` made. The message names the folder, so you can copy
    the files back by hand.
  - On a CI runner that keeps the project folder between jobs, delete the file before the job runs `ssai provision`.
- **A gateway that needs a newer `ssai` now stops `ssai run`.** Before, the run went on with the last known rules of the
  workspace.
- **Settings pages save in one way.** A switch on its own is saved at once. The fields of a card are saved with the
  **Save** button of that card, and **Discard** puts the stored values back.
- **Errors look the same on almost every page**, and stay until you act on them.

### Fixed

- When the console could not read the stored settings, the pages **Budget**, **Defaults**, **Accounting** and **Response
  Cache** showed default values, and **Save** stored them over yours. They now show no fields until the settings are read,
  with **Try again**.
- Changing tab in **Settings** lost what you had typed. The console now asks first.
- When the gateway refused a change made with a switch, some switches kept showing the new value, for example the switch of
  an A2A agent. They now go back.
- **Wipe All Data** asks you to type a word first.
- A screen reader now reads the name of each switch, and a workspace can be opened from the list with the keyboard.
- Emptying a number in **Settings** and pressing **Save** said "saved" but kept the old number. **Save** now waits for a
  number.
- **Settings → Guardrail**: changing only the project ID of Lakera Guard said "saved" but kept the old one. The page now
  asks for the API key too.

### Security

- **On macOS, a tool in the native sandbox can no longer read the configuration folder of `ssai`.** This folder holds your
  sign-in and the keys of all your tools. Only the certificates that the run needs can be read.
- **In a CI job, the automation key is sent only to the gateway that the job names.** A record in the project can no longer
  send it to another address.

## [2026.12.71]

### Added

- **The guardrail can check what tools say about themselves.** A model reads the description of a tool as an instruction, and
  the operator of an MCP server can change it at any time. The new check **Tool descriptions** reads the descriptions that a
  client sends to a model, the lists of an MCP server, and the instructions of the server. **Observe** records a finding.
  **Enforce** replaces the description with a notice, and the tool can still be called. The check is **Off** until you turn
  it on. Start with **Observe**: a harmless description can be flagged by mistake.

### Changed

- **The sensitivity High for prompt injection finds clearly more than Medium.** It was so close to Medium that it changed
  little. A profile that already has High goes on exactly as before, and its page now says **Medium**, which is what it is
  close to. To find more, choose High again and save. High is also wrong more often: read the findings in **Observe** first.

### Fixed

- **The Overview and the list of servers no longer wait for many seconds in an organization with many servers.** The state
  of the servers was read again for each of them.
- **A web search in Claude Code is no longer taken for an attack.** Claude Code ends each search result with a reminder
  to the model, written as an order. The guardrail's check of tool results flagged nearly every search for it, and in
  **Enforce** it withheld the result. The reminder is now left out of what is checked; the result itself is still read.
- **Settings → Guardrail no longer shows an empty form when the settings cannot be read.** After a failed read, **Save**
  replaced the classifier's address and limits with empty and default values. The page now says so and offers to try again.

## [2026.12.70]

### Added

- **Two ready-made tool profiles.** Every organization, new or existing, gets them beside the Default. Nobody uses them until
  an administrator assigns one to a workspace, and then they block at once.
  - **No sandbox**, for clients that run on a person's own computer: they can read, search and browse. Commands, file changes
    and anything sent elsewhere are blocked.
  - **In a sandbox**, for clients that run in one: commands, file changes and installs work. What leaves the sandbox or is not
    needed in it is blocked: `git push`, publishing, deploying, `ssh`, `sudo`, messages. On 11,337 commands of real sessions it
    stopped 2.4 %, most of them `ssh`.
  - You can edit them like any profile. An update corrects the rules you did not change, and a profile you delete does not
    come back. The Admin Guide has the full table and the limits.
  - They cannot be the Default. To use the rules of one for the whole organization, make a copy of it, set the copy as the
    Default, and set the Default to Enforce.

- **A tool rule can match a command by what it does.** The new target **command** lists each command a shell line runs, the
  program first and without its folder. `^git push` matches `timeout 60 /usr/bin/git push`, and not a text that mentions it.

### Changed

- The rule **Credential access via shell** no longer blocks a command only because it reads `process.env.NAME` in code. It
  still blocks `.env` files, keys and everything under `/root`.
- **More client tools are recognized**, so the shipped rules act on them: Claude Code's `Monitor` and `PowerShell` as shell
  commands; Qwen Code's shell and file tools; the file edits of Gemini CLI (`replace`), Crush (its downloads too), OpenCode
  (`multiedit`) and Mistral Vibe, and its scripts; the file reads and changes of Continue; the file reads of Crush; and pushes
  through a git or GitHub server.
- The files Gemini CLI reads and writes, and the addresses it fetches, are now checked. The rules on credential files and
  cloud metadata did not see them.

### Fixed

- **On calls to MCP servers and agents, a rule that only classifies could hide a block after it.** The call was labelled and
  allowed. A classification no longer ends the check.

## [2026.12.69]

### Added

- **A guardrail profile now says what to do for each kind of text.** User messages, tool results from the client, MCP
  results, web pages, agent replies and model responses each have their own mode: **Off**, **Observe** or **Enforce**. For
  prompt injection, each also says what happens when the check fails. Before, one mode covered all of them. Nothing changes
  at the upgrade: every profile keeps doing what it did.
- **Lock a check for every workspace.** On the Default profile, a lock makes a check the minimum: another profile can be
  stricter but not weaker, and no workspace can turn its guardrail Off, except the Agent workspace.
- **Prompt injection and personal information have their own tab** in a guardrail profile.

### Changed

- **BREAKING (API):** `GET` and `PATCH /api/v1/admin/profiles/{id}/guardrail` have a new body: a list of `checks`, and the
  settings of `injection` and `pii`. A field of the old body is refused with 422 and nothing is saved. Change your scripts
  before you upgrade.
- If you roll back to the release before this one, each kind of check takes the strictest mode and the strictest choice of
  its checks, and the locks are lost.

### Fixed

- A Layered guardrail profile with no change of its own showed the built-in settings, while the gateway used those of the
  Default profile. It now shows what the gateway uses.
- Saving a guardrail profile changed a sensitivity that was set by the API to the nearest of Low, Medium and High. It is
  now kept until you choose another one.
- OpenAI Responses: tools that a request makes available in the middle of a conversation (a `configuration_update` item)
  now follow the tool rules like every other tool, and a remote MCP server named there is refused.
- When a client sent the same conversation twice at the same moment, the guardrail could report one finding two times.

## [2026.12.68]

### Added

- **Models can run code with your MCP tools.** For work that needs many calls, a model can now write one short Python
  program instead of calling the tools one by one. The gateway runs it in a sandbox, makes its calls, several at a time,
  and gives the model only the result. In our test with Codex, twelve questions took 3 tool requests each on average
  instead of 23, with fewer tokens and the same right answers. A small model wins less: the Admin Guide has the figures.
  - **Off by default.** Switch it on for a workspace, in its **Access** tab: "Let models run code with these tools". It
    applies to the MCP servers set to **Search and call**, and adds the tool `run_code` beside `search` and `call`.
  - **Each call of a program is a call like any other.** The tool rules, limits, guardrail and sign-ins decide on it, and
    it has its own entry in the audit log. A session and a request show the calls inside their program.
  - **A program has no network, no files and no secrets**, and at most 45 seconds and 100 calls.
  - **When a program fails, the agent can go on.** It reads why, which calls were already made and with what arguments,
    and how to continue with `call`.
- **Programs have a memory limit of their own**, taken from no other part of the gateway: 20 % of its memory, or
  `MCP_PROGRAM_MEMORY_MB`. When it is full, programs are refused or stopped, and model requests go on. **A gateway that
  offers it needs at least 1 GB of memory**; with less than that, `run_code` does not appear. The Operator Guide says how
  to choose the size.
- New metrics count the programs by result, their calls and the memory they hold, and an alert says when programs are
  refused because the gateway is full.

## [2026.12.67]

### Added

- **The dashboards tell a lost request from one that was served on a retry.** Coding agents send a failed request again by
  themselves, so many failures cost nobody anything. **What became of failed requests**, on the overview and on the LLM
  page, puts each failed request in one of six rows: failed, refused by the gateway, invalid, tool error, served on a
  retry, stopped by the client. Each row opens its requests, and the audit log has the same six as filters.
- The overview says how many requests another server answered after the first one had failed.
- An audit row says when its request was served on a retry.

### Changed

- **BREAKING: an error is a request that failed for good, on every dashboard.** Every error figure, `error_count` and
  `errors` in the API, leaves out what a later request of the same conversation made up for and what the client stopped,
  and opens exactly the requests it counts (`error_category=_final`). `failed_count` is every failure. A server's own
  page still counts each time that the server failed.
- **BREAKING: charts show more detail over a long period.** A chart of 7 days has a point every 2 hours, of 30 days every
  12 hours. In the API, the time series answer with `bucket_secs` in place of `interval`, and
  `/analytics/cross/timeseries` with `failures` in place of `error_count`.
- **BREAKING: `/analytics/errors` answers `failed_count` in place of `total_errors`.** It counts every failed model
  request, by cause, status and model. On the LLM page the list is now **Causes of failed requests**.
- **An MCP call the gateway refuses says why.** A policy, a limit, a missing sign-in, a refused address and an invalid
  request each have their own cause. All were recorded as `rpc_error`, which is now only for a failure of the server.
- The audit log's error filter lists every cause the gateway records. Budget, capacity and policy refusals, among others,
  were missing.

### Fixed

- **A request refused by a limit or a budget now says who sent it.** Its audit record has the client, the model and the
  conversation, so the retry that follows is recognised. They were empty.
- An MCP call whose client does not send the id of the model's tool call is linked to the answer that asked for the same
  tool with the same arguments.
- **Send** in a session's export shows the result: waiting, sent, or failed with the reason.
- Lines on the MCP charts and links in the activity graph were too thick.

## [2026.12.66]

### Changed

- **In Observe, the check of prompts no longer delays a model request.** With **Scan inbound prompts** on, each request
  waited for the classifier, also when the guardrail only observed. It now leaves at once, and the finding is added to its
  entry in the audit log when the check ends. **Enforce** still waits, because it decides what the model may read.
- The metric `streamscope_proxy_guardrail_scan_seconds` still measures these checks. In Observe, it is no longer a time
  that requests waited.

### Fixed

- **A finding is no longer lost when the request fails.** When the provider refused a request or did not answer, its audit
  entry did not show what the guardrail had found, and the client's next try did not show it either. Both now do.
- **A Gemini function that describes its parameters with `parametersJsonSchema` lost them.** The model saw a function
  with no parameters. The description now reaches Gemini as the client wrote it, and other providers in their own form.
  The function's other settings, such as `responseJsonSchema`, are kept too.

## [2026.12.65]

### Added

- **Explore the activity around a session or a request.** **Explore** opens a page with everything that happened at that
  time: users, clients, sessions, models, MCP servers and tools in one graph, with a timeline and the details of what you
  select below it. Members have it in the portal for their own activity, over 24 hours at most. A Portal & clients
  profile can hide it.
- **An MCP call is shown under the answer that asked for it.** Claude Code and Codex send the id of the model's tool call
  with the MCP call, and the gateway now records it. In a session, the call is under that tool call, also when several
  agents work at the same time or the client names no session, and a request lists the MCP calls its answer asked for.
  For other clients, and for calls recorded before this version, the session still places a call by its time.
- The detail of a search or a fetch by the built-in web server links to the MCP call it was made for.

### Fixed

- A session's duration and the pauses between its turns counted the time of some answers twice, or not at all. They now
  run from the first request to the end of the last answer.
- A server's page over 7 or 30 days no longer takes many seconds to load when the server was added recently.

## [2026.12.64]

### Added

- **The guardrail can check what your MCP servers answer.** A tool can return text that somebody else wrote, with
  instructions hidden in it. Switch on **Scan MCP results** in a guardrail profile (it is off by default) to check the
  results of tools, prompts and resources. In **Observe**, the answer goes to the client without waiting and a finding is a
  badge on the MCP call. In **Enforce**, a flagged result is withheld: the model gets a tool error that says so and
  continues, and the audit log keeps the original.
  An error message from the server is checked too. When the guardrail could not check an answer and the profile withholds
  in that case, the badge says that the content was withheld.
- **A tool's result is checked once and counted once.** The client sends the result back in its next model request: the
  gateway does not check the same text again, and marks the request **Already Reported** instead of counting a second
  finding, also when the client added a line to the text or cut it.

### Changed

- **Enforce now also applies to the built-in web tools called directly** (`/mcp/web`). Before, a flagged page was
  marked and still delivered. The finding is now on the MCP call in the audit log, not on the web record. To keep the
  old behaviour, give the workspace a profile in **Observe**.
- The text that replaces a withheld content is now a fixed sentence. It no longer names the page or the agent: the audit
  log does. A client that sends it back as history is no longer flagged for it.
- The daily guardrail alert and the **Guardrail** figure of the Overview now also count MCP calls and calls to agents.

## [2026.12.63]

### Changed

- **Sessions is one list again.** A run of `ssai run` with several conversations is one row, with their total turns,
  tokens and cost. Click it to see them. A run with one conversation is simply that conversation, with the tag
  **Sandboxed**. The separate **Runs** tab is gone. The portal has the same list.
- **Session rows are easier to read.** The title comes first, then the alert, then one quiet line with the person, the
  app, the workspace and the model. Turns, tokens, cost and last activity are in columns. An arrow opens a run, or
  the sub-agents of a conversation. The name of the key is on the session's page.
- **A run that only used tools is in Sessions too**, for example `Cursor run · tools only, no conversation`.
- **Sessions opens much faster on a large organisation.** With 100,000 sessions in a month, sorting by cost takes about
  0.3 seconds instead of up to 2, and a page far down the list about 0.1 seconds instead of 1.
- **BREAKING (API):** `GET /api/v1/admin/runs`, `GET /api/v1/admin/runs/{run_id}/sessions` and their portal
  equivalents are removed. Use `GET /api/v1/admin/sessions?linked=by_run`: a row that stands for several sessions
  carries `run_group`, and `run_id` with `run_user_id` lists the sessions of one run. The number of requests and of
  failed requests of a run is no longer returned: read them from `GET /api/v1/admin/audit?run_id=`.
- **Audit Log opens much faster on a busy organisation** when it lists one kind of request, and so does **Requests** in
  the portal. The statistics of **Transforms** and the usage of a workspace's members are faster too.
- The **Outside the sandbox** button is gone from the filters of Audit Log and Sessions. Tick **Outside the sandbox** in
  the **Badges** filter instead. Links that use it still work.
- Conversations from before the upgrade show without the **Sandboxed** tag, each on its own row, until their next turn.

### Fixed

- A link to Audit Log or Sessions with a misspelled badge says that the badge does not exist. Before, it showed the whole
  list, as if every row had the badge.
- In the console, a link clicked just after typing in a filter opens. Before, the click could be lost.

## [2026.12.62]

### Added

- **Search and call: many MCP servers in one connection.** On a workspace's **Access** tab, choose for each MCP server
  how AI clients reach it: **All tools** (the default, as before) or **Search and call**. The servers with **Search and
  call** share one connection with two tools: `search` finds a tool by what it does, and `call` runs it. The model no
  longer loads the description of every tool: with 75 tools, a request started about 9,100 tokens shorter in our test.
  Tool rules, limits, guardrails and the audit log apply to the tool that runs. Members get the new connection with
  `ssai sync` or the Quickstart page.
  Keep **All tools** for small models, and for clients that already load tools only when they need them, such as Codex:
  the Admin Guide explains why.
- With OAuth, a user approves this shared connection once for the workspace. Servers added later are included.
- The audit log marks a call made this way with the badge **Via search**.

### Fixed

- A user no longer loses the sign-in to an MCP server when their client disconnects while the gateway renews it.
- When an MCP server restarts and forgets the gateway's session, the gateway opens a new one and sends the call again,
  instead of returning an error. It does so only when the server says that the session is gone, so no call runs twice.
- When a sign-in to an MCP server cannot be renewed, the client gets a clear message instead of the technical error.

## [2026.12.61]

### Added

- **A light theme for the console and the portal.** A small moon, sun or screen icon at the bottom of the menu
  changes the theme: dark, light, or the one of your device. The browser remembers the choice. Dark stays the
  theme until you choose another.

### Changed

- **The charts are redrawn.** Each one uses the chart type that fits its data, with colours that stay easy to tell
  apart, for colour-blind readers too, in both themes.
- **You can read a chart in more ways.** Show it as a table, select a name in its key to hide that part, or move
  through it with the arrow keys.
- **Failed requests have their own chart on the Overview**, so a few failures stay visible beside many requests.
- **A server's page shows each endpoint on its own.** The KV cache, the prefix cache and the time between tokens have
  one small chart per endpoint, and the wait has one per priority class. Before, the lines of all endpoints were
  drawn over each other.
- **Counts over 7 days on a server's page are shown per 6 hours**, so the columns are wide enough to read. Lines such
  as latency stay hour by hour.
- The version, the source link and the theme icon stay in sight at the bottom of the menu while the menu scrolls.
- Muted text and error text are slightly lighter in the dark theme, so they are easier to read.

### Fixed

- After you change the period on a server's page, the charts no longer show the previous period's figures while the
  new ones load.
- A chart's key names a target or a limit only when the chart draws it.

## [2026.12.60]

### Changed

- **BREAKING: the guardrail needs the classifier extension 2026.12.9 or later. Upgrade the extension first, then
  Streamscope.** The new extension also works with the earlier Streamscope release, so checks continue. In the
  other order, checks fail until the extension is upgraded: text is sent unchecked, or withheld if the guardrail
  profile says so.
- **BREAKING: your own text-classification server (Hugging Face Text Embeddings Inference, or another `/predict`
  endpoint) no longer works as a classifier.** Install the classifier extension in its place. The protocol
  `hf_text_classification` is replaced by `guardrail_check`, and the upgrade changes your saved setting. The settings
  field `positive_label` is gone. OpenAI-moderations services and the hosted detectors work as before.
- **BREAKING:** this release cannot be rolled back to an earlier one: earlier releases do not know the new protocol
  and would check nothing. `ssai-stow rollback` refuses it and says so. To go back, restore the backup taken before
  the upgrade.
- **BREAKING: in enforce, a request is refused when the classifier does not answer and the profile says withhold**, and
  when the user's latest message is flagged or could not be checked in full. Nothing is sent to the model. Before, the
  model received a placeholder and answered it. The client gets HTTP 503 (`guardrail_unavailable`), which it may retry,
  when the classifier did not answer, and HTTP 400 (`guardrail_blocked`) for the message. A tool result, attached
  document or older message that is flagged or not checked in full still becomes a placeholder, and the request
  completes.
- **BREAKING: Test Classifier** shows the model that answered, the scores of two samples and the time for 8 KB of
  text, and says when the extension is too old. The chunk sizes and labels are gone from the page and from the
  administration API's answer.
- **The guardrail's detector timeout is now the most one check may take**, 2 seconds by default, however much text
  there is. Before, it applied to each call to the classifier, so a slow or failing classifier could hold a request for
  10 seconds or more. The newest messages are read first. What is not read in time follows the profile's **on detector
  error** choice, as before. If your users work in very long conversations and you chose **withhold**, set a longer
  timeout under **Settings → Guardrail**.
- All new messages of a request are checked in one call to the classifier extension, and long texts are sent whole.
  **Max Windows** no longer applies to the extension.
- The guide advises a GPU for a classifier in production. A classifier on a CPU is for tests.
- Built with Stowage 0.75.0 (was 0.74.0).

### Added

- A response to a request that had content withheld carries the header `x-streamscope-guardrail`, with how many items
  were withheld and why.
- The metric `streamscope_proxy_guardrail_scan_seconds`, on the Gateway dashboards, and the alert
  **StreamscopeGuardrailScansUnread**, for a classifier that fails or does not answer in time. The gateway overhead
  metric no longer includes the classifier's time.

### Fixed

- If the gateway cannot read the saved classifier settings, it now reports an error, and a profile that says withhold
  withholds. Before, it checked nothing and said nothing.
- When the model behind the classifier's address changes, messages already checked are checked again with the new model.
  Before, the previous model's results were kept for a time.

## [2026.12.59]

### Added

- **A clear page when something goes wrong.** An unknown address or a page that fails to open now says what happened,
  with a way to try again or go to the home page. It shows the error code to give to your administrator.
- **A progress bar at the top of the page** while a slow page opens, in the console and the portal.

### Changed

- **Help texts are never cut off.** They open above everything else, also inside a dialog or a table that scrolls.
- **Text areas grow with what you type**, up to a limit.
- **Dialogs are easier to use with the keyboard.** The confirmation dialogs of the LLM gateway page keep the focus
  inside and close with Escape, and the page behind a dialog no longer scrolls.
- Animations are reduced when your system asks for less motion.
- The console's web framework and libraries are updated to their current releases.

### Fixed

- **Enter on Cancel cancels.** In a confirmation dialog, Enter confirmed the action even when the **Cancel** button had
  the focus.

## [2026.12.58]

### Added

- **A "Destructive command" detector for your own tool rules.** It reads each command and judges what it deletes by
  where it is and how deep, so `rm -rf /tmp/build` is cleanup and `rm -rf ~` is not.

### Fixed

- **The built-in "Destructive commands" rule no longer blocks ordinary cleanup.** It refused an `rm -rf` of any folder
  inside `/`, your home or the current folder, such as `rm -rf /tmp/build`, `rm -rf ~/.cache/x` or `rm -rf .git`, a `dd`
  that writes a file, and a `chmod 777` of any path. It now uses the detector: it blocks a recursive delete of `/`, a
  top-level folder, a system folder or one of its folders (`/usr/lib`, `/var/lib/docker`), a home (`~`, `/root`,
  `/home/dana`, `/c/Users/dana`) or a folder directly in it, or the whole current or parent folder (`.`, `..`, `*`,
  `.*`), however the flags are spelled, also through `ssh` or `docker exec`; a `dd` or `>` onto a disk; `mkfs` and
  `wipefs` of a disk, and `shred`; and a `chmod` that lets everyone write (`777`, `666`, `o+w`) to `/`, a system folder,
  a home, its key folders, the Docker socket or a credential file. Emptying `/tmp`, `/var/cache` or a home's caches
  (`~/.cache`, `~/.gradle`) is cleanup. If you edited this rule, your copy is kept: compare it with the built-in one.
- **The commands of a Responses built-in shell call are read one by one.** A rule read them as one line, so a word of
  one command could read as part of the one before it.

## [2026.12.57]

### Changed

- **BREAKING: transform scripts are written in Python.** Scripts in the previous language no longer run, and they are
  not converted. **The upgrade deletes the scripts your organisation wrote**, and the experts' pending script
  suggestions: copy what you need from **Governance → Transforms** first. Redaction scripts are included, so nothing
  they removed is removed until you write them again. A supplied script that you edited goes back to our version; it
  stays on or off as you left it, and one you deleted stays deleted. One you renamed is deleted, and comes back under
  its own name, on or off as we supply it. A transform profile of its own (**Standalone**)
  loses its copies of the supplied scripts: after the upgrade, open the profile and choose **Reset to seed**. The
  supplied scripts come back in Python, each on or off as we supply it: switch on again those you used. If you
  edited the **Transform Suggestions** text of the experts, it goes back to ours too. The Admin Guide explains how to
  write a script.
- **BREAKING:** this release cannot be rolled back to an earlier one: earlier releases cannot run Python scripts.
  `ssai-stow rollback` refuses it and says so. To go back, restore the backup taken before the upgrade.
- **Scripts run in a sandbox**: each run may do about 100 milliseconds of work and use 32 MB, and has no access to
  files, the network or another organisation's data. The work is counted, not timed, so a busy server does not stop a
  script early. A script that fails or runs too long ends only its own run.
- **A script that returns nothing or the wrong type now fails with a message** that says what is wrong. Before, it was
  ignored, or it emptied the conversation.
- **BREAKING:** the setting `rhai_fail_mode` of the administration API is named `script_fail_mode`. Its value is kept.

### Fixed

- The two supplied scripts that anonymize email addresses never matched an address.
- An expert's suggested script for several models or apps was dropped instead of shown.
- In fail-closed mode, the notice that replaces a withheld response block no longer shows the script's error, which
  could quote the script and the content it withheld. The error stays in the audit.

## [2026.12.56]

### Changed

- No change of its own: this release publishes the changes of 2026.12.54 and 2026.12.55, which were not released on their own.

## [2026.12.55]

### Security

- **A request whose client leaves is recorded and charged.** Before, a model, media or MCP request whose client hung up
  before the answer began left no audit row and moved no budget, though the provider had received it. It is now recorded
  as **Client disconnect** (499), and a priced request is charged an estimate of its input, marked **Estimated cost**.
  A client that read a stream and left before its usage count is charged the same estimate.
- **A video, image or embeddings request can no longer cost nothing.** A video request naming no length, an image answer
  that counts no image and an embeddings answer with no token count are charged an estimate from the request. A
  transcription answered as plain text (`text`, `srt` or `vtt`) carries no duration and is still marked **Unpriced**.
  "Budgets" in the Admin Guide lists each case.
- **A caller can no longer choose which of your provider organisations is billed.** The `OpenAI-Organization` and
  `OpenAI-Project` headers travel only with the caller's own provider key, and the provider's organisation id is no longer
  shown to a caller using the gateway's key.
- **Secrets in the details of an audit record are always masked.** One setting's change showed the agent's key.

### Changed

- **The size of the platform's database is shown only to platform administrators**, on the new **Settings → Database**
  tab. An organisation's **Audit Retention** tab shows its own savings only.

## [2026.12.54]

### Added

- **Limit where administrators connect from.** Two new optional settings take addresses and networks, IPv4 and IPv6:
  `ADMIN_ALLOW` for the console and API of an organisation, and `SYSTEM_ALLOW` for the platform. They cover sign-in, setup,
  invites, open sessions and automation keys. The portal, the gateway, `ssai` and MCP sign-in stay open. Without them,
  access is open as before. See "Limit where administrators connect from" in the Operator Guide, also for how to get back in.

### Security

- **A shared workspace shows only what was sent through it.** When one person used the same client session with keys of two
  workspaces, members of a workspace that shares its conversations could also read, and download, what that person
  had sent through the other one. A rule that sends sessions to another product sent it too.
- **Disabling a user ends the access of their MCP clients at once.** Before, a client could go on for up to an hour. When you enable
  the user again, their clients continue by themselves.
- **An A2A agent can no longer put text where the screening does not look.** The caller receives only what the gateway could read.
  A reply in a wrong shape is refused with the error `-32006`, and what is not in the A2A protocol is left out. The audit trail keeps
  the whole reply. A request that names a member twice, carries a member JSON-RPC does not define, or has an id that is
  not a string, a whole number or null is refused with `-32600`: the agent could read it otherwise than the gateway did.
- **A model server, MCP server or agent can no longer stop the gateway** by sending a very long run of empty frames in a stream.

### Changed

- The Admin Guide now says that everyone with access to the same A2A agent shares its tasks, also across workspaces.
- The Operator Guide now says that the database snapshots of old upgrades are not encrypted and are yours to delete.

## [2026.12.53]

### Security

- **A key whose maker has left is shown until you handle it.** A key of a service account, and a key made for another
  person, keeps working when the administrator or manager who made it leaves. That person saw the value of the key,
  and nothing said so. Now every key remembers who made it. When that person loses the role, by hand or by your identity
  provider's groups, the dashboard, the notifications and **Governance → Keys** (status **Maker has left**)
  name the key until you rotate or revoke it.
- **A manager can use only the automation accounts that managers made for the workspace.** Before, a manager could make a
  key on any service account of the workspace, and read that account's conversations with it.
- **A manager's automation account has a limit.** Each such account now has the workspace's member limit, where it had
  none, and a manager cannot make a lasting gateway key for a service account. Several accounts each have their own limit:
  the workspace's pool bounds them together. As before, an automation account is
  not asked for a sandbox: its keys now end within 24 hours.

### Fixed

- Rotating a service account's `vk-` key that is bound to one provider keeps that binding. Before, the new key reached every
  pass-through provider of the workspace.

### Changed

- **BREAKING:** a gateway key made with a manager's automation key (`ak-`) must expire within 24 hours. `ssai` already does
  this (2 hours by default). A script that calls the portal API must send `expires_at`, and `--key-ttl` takes 24 hours
  at most with an automation key.
- **BREAKING:** the portal API no longer takes an `email` for a new automation account. The gateway always chooses the
  address. Before, a manager could take the address of a future colleague and so block their first sign-in.
- **Before you update:** automation accounts that managers made now count against the workspace's member limit. If a job
  needs more, set an exception for its account under **Workspace → Rate Limits**.
- **After you update**, on **Governance → Keys**:
  - Rotate the keys that people who left may know. Keys made before this version do not name an administrator: they show
    **Maker not recorded**, or **Made by an administrator** (or **a manager**) without an address.
  - Look at the **Portal automation** keys. A manager could make one on a service account of yours: revoke those you do not
    want.
  - Look at gateway keys of automation accounts that never expire. Revoke those that nobody needs.
  - An automation account created through the API with an address of its own is no longer shown to managers. Its keys
    keep working, and you manage it under **Service Accounts**.

## [2026.12.52]

### Added

- **Send sessions to another product** (**Governance → Session export**): an organisation can send sessions to any
  product that takes OpenTelemetry, such as Phoenix or an OpenTelemetry Collector. An export profile, chosen per
  workspace, says when: an expert's alert, a guardrail finding, a blocked tool call, a random share of all sessions, or
  by hand from a session or a request. Nothing is sent until you add a rule.
  - Each rule says how much is sent. **Redacted** replaces people's names and credentials and masks the personal data the
    gateway recognises; **Metadata only** sends no text; **Full** sends everything.
  - Each question is one trace, from what the user asked to the final answer. Inside are the model calls, the tools
    each one asked for with their results, and the calls that passed through the gateway. A blocked tool, a guardrail
    finding and an expert's alert are marked, so they are easy to find in a list.
  - A rule can also send a small security event, with no text of the conversation.
  - The **Deliveries** tab shows what is waiting, sent and failed, and why. Failed sends are tried for 24 hours.
  - A product on a private address must be allowed by the platform administrator under **Settings → Egress →
    Session export**. A new alert, `StreamscopeSessionExportsGivenUp`, tells operators when sessions were not delivered.

### Changed

- **BREAKING:** a downloaded session is now an OpenTelemetry traces file (OTLP JSON) instead of the gateway's own
  format. A script that reads the old file must be changed. The levels, the size limit and who may download are the same.
- A downloaded session now says how a turn that failed without an answer ended: its status, error and badges.
- The Sessions list also shows when a guardrail finding or a blocked call happened in a session of MCP or agent calls only.
- A session's page shows what the guardrail found in an MCP call.
- Built with Stowage 0.74.0 (was 0.73.1). **After the upgrade, take a new `secrets export` and a new backup**: each
  backup now has a seal, and a replacement machine created from the new export checks it and restores the backup without
  `--unrecorded`.
- On the VM, the console changes only the schedule and the profile of the backups. The destination, the encryption keys
  and the retention are the operator's, as each can lose the backups. To change them in the console again, run
  `ssai-stow backup config --open` once. **Appliance → Backup** says which settings are the operator's.

### Security

- The HTTPS front and the VM's backup runner carry BusyBox 1.37.0-r35 (CVE-2026-124747, CVE-2026-38755,
  CVE-2025-60876).

## [2026.12.51]

### Added

- **Spare capacity over a rate limit** (workspace → **Limits** → **When an LLM rate limit is reached**): a chat
  request over its requests or tokens per minute can be served instead of refused, when its model is on a
  *Gateway-managed* server that has room. It always goes after every request within its limit, never goes to a
  hosted fallback, and does not count toward the per-minute limits. Budgets still count it and still refuse. It is
  off until you turn it on. The audit entry says **Over limit, spare capacity**, and Dashboard → **Servers** counts
  these requests.

### Changed

- A request refused for a rate limit (HTTP 429) now carries `Retry-After`: the seconds until the limit starts again.

## [2026.12.50]

### Added

- **Apps** (**Auth → Apps**): an application your people already sign in to with AD FS or Keycloak, such as
  LibreChat, moves behind the gateway with one short setup. Its people do nothing: they keep their sign-in, never
  open the portal, and join the app's workspace with their first request. Each request is recorded under the person.
  The page makes the workspace, gives the values to copy for the provider and the application, and checks a pasted
  token, saying which check fails and what to change.
- Removing a person from a workspace, or deleting them, says first when an app will bring them back, and offers to
  disable the account instead.

### Changed

- **BREAKING:** this release cannot be rolled back to an earlier one: it removes tables that earlier releases read.
  `ssai-stow rollback` refuses it and says so. To go back, restore the backup taken before the upgrade.
- **BREAKING:** app connections (a workspace's **Access** tab) are replaced by apps and are not carried over: an
  application connected before 2026.12.50 is refused until you add it as an app. The audience is now made by the
  gateway: put the new one at your identity provider. The API `/api/v1/admin/idp-connections` is replaced by
  `/api/v1/admin/oidc-apps`.
- **BREAKING:** an app's people are recognised by the identifier of the identity provider, no longer by their address:
  an address given to a new colleague does not open the former colleague's account. With AD FS, the app's Web API needs the
  **Primary SID** rule (Admin Guide, *Apps*); without it, requests are refused and the answer names the rule.

### Security

- After a change of the **Issuer URL**, somebody who was given the address of a colleague with a protected AD FS
  account (Primary SID) could be linked to that account at sign-in. Another person of the same Windows domain is now
  refused.
  A sign-in from AD FS without the Primary SID is refused on such an account too, also after a change of the **Issuer
  URL**: add the claim rule at the new address first.
- The Primary SID is read from AD FS only. An account that 2026.12.49 gave one from another provider is recognised by that
  provider's identifier again.

## [2026.12.49]

### Security

- **AD FS:** a new person who was given a former colleague's user name could sign in to that colleague's
  console and portal accounts, because AD FS gives both the same identifier. The gateway now recognises
  people by their Windows account number (Primary SID) as soon as AD FS sends it. **To do:** add one claim
  rule on AD FS, *Pass Through or Filter an Incoming Claim* with the type *Primary SID* (Admin Guide, *AD FS*).
  Each account moves at its person's next sign-in, and the **Auth** page counts those still to move. **Also remove
  the accounts of people who left:** they never sign in again, so they stay open to whoever gets their user name.
  Identity providers that never reuse an identifier, as OpenID Connect requires, are not affected.

### Added

- **Unlink** (Accounts → Edit) now also covers the console account. Use it when a person was created
  again at your identity provider, or after you changed the **Issuer URL**.

### Fixed

- A console administrator whose account the group sync had switched off gets it back when they return to
  the group, also when their address changed meanwhile.
- Single sign-on that gives a switched-off console account back also removes its old password.

## [2026.12.48]

### Added

- A tool rule that blocks can act **Only outside the sandbox**: it blocks the requests marked **Outside the
  sandbox** and no other. It is a step between the Sandbox settings Observe and Enforce. It needs one of the
  two: where the setting is Off, no request is marked and the rule does nothing. A person's pass-through key
  (`vk-`) is always marked, in a sandboxed run too.

## [2026.12.47]

### Changed

- Single sign-on to the portal links an account to the person, by the identifier the identity provider
  gives them, as the console does. A changed address keeps the account, and somebody who is given
  another person's old address no longer reaches it. Each person is linked at their next sign-in. To
  give an account to another sign-in: Accounts → Edit → **Unlink**.
- Accounts → Edit changes a person's email address, for the console and the portal together.

### Fixed

- Many requests without a valid key no longer push the records of real requests out of the audit trail.
  The gateway records the first 600, then one a second, and counts them all.
- Deleting a workspace also ends the MCP sign-ins it gave access to.
- Deleting an MCP client also ends a sign-in it had started and not finished.
- Revoking an MCP token ends its whole sign-in. Its refresh token could make a new one before.
- Revoking an MCP client, or removing access to an MCP server, no longer misses a token renewed at the
  same moment.

## [2026.12.46]

### Added

- **Sessions → Runs**, in the console and the portal: one row for each `ssai run`, with the person, the
  tool, the sandbox, the number of requests and the cost. A row opens the run's sessions and its
  requests, and a request's **Run** line opens its run. Runs are listed where the workspace asks for
  the sandbox (Observe or Enforce).
- One click lists what was sent from **Outside the sandbox**: a button in the filters of Audit Log,
  Requests and Sessions.
- The audit and portal request lists take a `run_id` filter.

## [2026.12.45]

### Added

- App connections accept **Keycloak** access tokens, as they do AD FS ones: an app that signs its users
  in with Keycloak sends each person's token, and the request is recorded as that person.
- Admin Guide: how to set up sign-in with Keycloak, checked with Keycloak 26.8.

### Fixed

- App connections: a person whose email domain was taken off **Allowed domains** is refused, as at
  sign-in. An address with a look-alike letter no longer matches another person's. A token bound to
  a key or a client certificate is refused.
- Where a workspace asks for the sandbox, a tool keeps the key of its run when another tool of the
  same workspace was set up with `STREAMSCOPE_GATEWAY_KEY`.

## [2026.12.44]

### Added

- **Ask for the sandbox** (Portal & clients, Sandbox tab): the gateway sees whether a request comes
  from `ssai run` in a sandbox. **Observe** marks a request from outside, **Enforce** refuses it.
  Each run gets its own short-lived key, tied to a recent sign-in. Service accounts are not asked.
- Requests and Sessions: a request shows its **Run** (sandbox and system), and the badge **Outside
  the sandbox** can be filtered.

### Changed

- A profile that required the sandbox now starts on Observe: nothing more is refused, and requests
  from outside the sandbox are marked. **Require the sandbox** is now called **Refuse `ssai run
  --sandbox off`**.
- To use a key for each run, a developer runs `ssai update` and `ssai sync` once. An older `ssai`
  keeps working where the mode is Off or Observe.

## [2026.12.43]

### Changed

- **BREAKING** (MCP): the gateway issues `Mcp-Session-Id`; one a client made up is a 404. Open
  sessions start again after the update. To group MCP calls with a conversation, send the
  `X-Session-Id` of its model calls.
- **BREAKING** (MCP): a key a manager or an administrator makes for a member no longer uses the
  member's connected accounts. The member creates a key in the portal. Keys made before this version
  keep working; the Keys page shows their maker as not recorded.
- **BREAKING** (LLM): an OpenAI Responses request with an `mcp` tool is refused, as on Anthropic.
  Connect the server through the gateway's MCP endpoint.
- **BREAKING** (API): an automation key (`ak-`) cannot create automation keys. It still creates
  gateway keys and rotates itself.
- **BREAKING** (API): an MCP sign-in is completed by `POST
  /api/v1/portal/mcp/connections/actions/complete`.
- **BREAKING** (API): a forwarded path's `rate_limit_rpm` is gone. It was stored and never applied.
  A forwarded-path pattern must be a path under `/v1/`.
- A provider that redirects to another host is refused. Set the server's URL to the address it
  redirects to. Still followed: http to https on the same host, and a forwarded download to its
  storage, without the key.
- Moving an LLM server, an endpoint, an A2A agent or the single sign-on issuer to another host asks
  for the stored credential again. Changing an MCP server's issuer, token or revocation URL asks for
  a new client ID and secret, and members connect again.
- CLI Sessions: revoking a device also revokes the gateway keys it made, unless you choose to keep
  them. The list shows how many work, and the real sign-in date.
- Accounts: enabling a user asks whether to sign them out everywhere first.
- `ssai login --device`: the code is typed on the approval page; a link no longer carries it.

### Security

- Changing a password signs the person out everywhere: console, portal, `ssai` and MCP clients. API
  keys stay.
- `ssai logout`, and disconnecting an MCP client, end the whole sign-in, with every copy of its
  token. A copied `ssai` token that was used ends the keys of that sign-in too.
- An MCP session, its events and their replay serve only the user who opened it. Connecting an
  account completes only for the user who started it.
- A block rule also removes the tools a provider runs itself, and those a request offers inside its
  input.
- Forwarded paths: a path that leads out of its rule, or that is another spelling of an endpoint the
  gateway serves itself, is refused.
- Stored credentials are never sent to another host on a redirect.
- A suspended organisation's open portal sessions stop at their next request.
- The CLI install scripts accept only a host name or address as their origin and are never cached.

### Fixed

- A request whose client hangs up is charged what the provider had reported, and is marked unpriced
  when the answer was never counted.
- Disconnecting an MCP account stops its use at once, also on a gateway that had renewed its token.
- A virtual server with several stateful servers keeps the client on one session.
- `ssai` commands that start together no longer end the sign-in, and a logout no longer disturbs the
  sign-in of another gateway.
- Guides: what to do about a lost computer, and what PII detection does not scan.

CLIs that must update: none. Updating `ssai` avoids being signed out by commands that start together.

## [2026.12.42]

### Added

- Dashboards: the Overview opens with **Spend**, **Requests**, **Error rate** and **Active users**.
  Headline figures say how they moved from the previous period, while your retention still keeps all
  of it. The LLM page adds the cost over time and **Top Workspaces**.
- Dashboards: one switch, **Order by**, orders all the lists of a page: by cost or requests (LLM), by
  calls, errors or P95 latency (MCP, Web, A2A), by risk, calls or users (Tools).
- Tool Calls: the **Result** filter shows only the failed or only the successful MCP and web calls.

### Changed

- Dashboards: every page follows the same rules. A page's lists count the same requests as its cards,
  bars compare with the first row, and an error is the same thing on every card, chart and list. The
  **Reliability** card, and the rows of a list ordered by errors, open exactly the failed requests.
- When a figure cannot be read, the page says so, and never shows another period's or workspace's
  figure in its place.
- The LLM dashboard's lists start with what costs most.
- Costs are shown in full up to $999.99 (`$250.00`, not `$0.3K`).
- MCP and A2A calls that an upstream refused over HTTP without a protocol error, such as a bare 401,
  are recorded with the error category `upstream`. Calls recorded before this version keep no
  category and are no longer counted as errors, so reliability on the MCP and A2A pages can seem to
  drop until they leave the period.

### Fixed

- Users dashboard: **Dormant Keys** listed keys in use, with a Revoke button, and said "Never used" of
  keys used before the period. It lists only keys with no request in the period, with the date of
  their last one.
- Users dashboard: on a busy organisation it could take more than 40 seconds to open over two weeks.
- Users dashboard: a person who belongs to two workspaces was counted twice.
- LLM dashboard: Top Clients and Top Models left out failed requests, some of which are billed, so
  they did not add up to the cost shown above.
- An organisation whose books are not in US dollars: a failed request was recorded in US dollars,
  which could turn the cost of a session, a user or a period into "mixed".
- MCP dashboard: the number of active sign-ins counted each sign-in at least twice.
- A2A dashboard: a reply stream that broke, or that the caller ended early, was counted as a success.
- Platform Overview: the latency figure counted hours without traffic, so it read too low.
- Database Statistics: the space saved on media was wrong, and the bars showed the space used.
- The Overview's chart left out web calls.

### Security

- A2A: an agent that sent an empty `result` beside its error message could get that message past the
  guardrail and the tool policy. Both are now screened.
- A2A: when a policy rule replaced text in a message, the guardrail did not check the parts the rule
  had left alone.

## [2026.12.41]

### Added

- `ssai run opencode --ui` also works in the Docker sandbox. OpenCode's server runs in the project's
  container, and `ssai` opens the web UI in your browser, signed in; no `--forward` is needed. The
  project's setup commands run first, for as long as they need.

### Changed

- With the sandbox chosen by `ssai` (`auto`), a project that runs in its container now opens `--ui`
  there too. The page then shows the sessions of the container; `--sandbox native` opens the web UI in
  the native sandbox, with the sessions made there.

## [2026.12.40]

### Added

- App connections: an application that signs its users in with AD FS, such as LibreChat, can send
  each user's AD FS access token to the gateway instead of a gateway key, on model, media and MCP
  requests. The gateway checks the token itself, with AD FS's public signing keys, and records each
  request under the person who signed in, who must be a member of the workspace. A connection can
  also make every request as one service account. Add one on a workspace's **Access** tab, under
  **App connections**; **Set up the app** shows the settings to copy into LibreChat. A connection's
  audience starts with the organisation's address on the gateway (the Proxy URL, `/t/` and the
  organisation's id); a connection for each user needs the organisation to sign in with that AD FS
  and to accept addresses AD FS does not mark as verified; a connection's service account must be a
  member of the workspace. An organisation has at most 20 enabled app connections. A connection has
  no budget of its own: the workspace's and each member's limits apply. The gateway reads AD FS's
  discovery document and signing keys over HTTPS every 5 minutes, or at once with **Refresh keys
  now**. An AD FS on a private network must be on the platform's `oidc` egress list.

### Security

- The Docker sandbox installs Node.js 24.24.0 (was 24.22.3), with the December security fixes.

## [2026.12.39]

### Changed

- `ssai run opencode --ui` works with OpenCode 2.6, whose web UI signs the page in with a token
  instead of a cookie. Update OpenCode to 2.6 or later: an older one still signs the browser in with
  a cookie, which every page served on `127.0.0.1` receives. OpenCode 2.6's web UI needs Chrome or
  Edge 137, Firefox 153, Safari 27, or later.

## [2026.12.38]

### Changed

- An outdated `streamscopeai.sh` refuses to run. When a newer release is on its channel, it stops
  with exit code 1 and prints the `docker run --rm --pull always … > streamscopeai.sh` line that
  fetches the current installer. `upgrade --version <version>` and `audit --version <version>` still
  reach an older release, and `STOWAGE_PINNED=1` runs an older installer on purpose, as a rebuild
  for a backup of that release needs. When the registry cannot be reached, the installer only
  warns. Only a command that chooses a release checks: `status`, `provision`, `secrets` and the
  other commands on the release you run do not, nor does an installed system's own installer. On
  Kubernetes, `k8s provision`, `k8s reset-db` (without `--new-baseline`), `k8s secrets`, `k8s kit`
  and a `k8s upgrade` that changes the running release refuse another release's script (exit code
  3) and name the line that fetches the running release's installer (Stowage 0.73.1).
- The OpenTofu package needs the Stowage provider 0.21.0 (was 0.20.0): install it as the Operator
  Guide describes before your next `tofu init`. It runs the release a box pins even when its
  channel has a later one, which 0.20.0 cannot do with this installer.

### Security

- The console runs on Node.js 24.24.0 (was 24.22.3), which fixes 4 high and 11 medium advisories in
  HTTP/2, TLS and crypto. It also uses `@sveltejs/adapter-node` 6.0.1 (CVE-2026-128123).
- Every image the release builds, the front included, carries BusyBox 1.37.0-r34 (CVE-2026-38753,
  CVE-2026-38754). The database image accepts both until the official PostgreSQL image ships the
  fix: nothing in it runs BusyBox `awk` or `sh` on input an attacker chooses.

## [2026.12.37]

### Added

- `ssai run --forward 5000` (several ports: `--forward 5000,8080`) lets you open in your browser a
  server the agent starts in the docker sandbox or the FreeBSD sandbox, at `http://127.0.0.1:5000`
  on your computer, while the run lasts. A project can list its ports in `.streamscopeai/sandbox.json`
  under `forward`. A port already taken on your computer stops the run when you asked for it with
  `--forward`, and only gives a warning when it comes from `sandbox.json`. The Linux, macOS and
  Windows sandboxes share your computer's loopback, so their servers need no forward; the run says
  so. A dev container's `forwardPorts` and `appPort` are not forwarded: list them in `sandbox.json`.
- `ssai sandbox default <auto|native|docker>` chooses the sandbox a plain `ssai run` uses on this
  computer. With `auto`, the default, a project that names its container (`image` or `devcontainer`
  in `sandbox.json`) and already ran in the docker sandbox here runs there again; any other run uses
  the native sandbox, and the run says why. After updating, such a project moves to its container on
  its next run: `ssai sandbox default native` or `--sandbox native` keeps the native sandbox.
- `ssai run opencode --ui` also works in the FreeBSD sandbox.

### Changed

- `ssai-stow audit` shows a table of each artifact's advisories (severity, CVEs, package, installed
  version, fix, standing, description), and `--sarif` prints the audit as SARIF 2.1.0 (Stowage
  0.72.0).

## [2026.12.36]

### Changed

- **BREAKING** — A model preset now says which tuning parameters the client may set: **All
  parameters enforced**, **Let users set some**, or **Users set everything**. Each parameter
  (reasoning, reasoning display, temperature, top-p, top-k, min-p, penalties, output cap, seed,
  verbosity, service tier) is applied whole: a parameter the client may not set is replaced by the
  preset's value, or removed when the preset states none; one the client may set keeps the client's
  value, the preset's value filling in only when the client sent none. A preset's reasoning no
  longer mixes with the client's (for example a client's effort beside the preset's thinking
  budget), and where the request cannot take the preset's reasoning (a forced tool, an output cap
  too small for the thinking budget) the preset gives way. Every change is recorded on the request
  and shown in the conversation view. A request a route's preset cannot be applied to is refused
  instead of sent without it. Existing presets that state values now enforce them and remove the
  client's other tuning parameters; one that states no output cap lets the client set it, and empty
  presets (the model's default) still let the client set everything. After a rollback, an older release ignores what the client
  may set and applies the stated values as before.
- The preset editor (Gateways › LLM › Upstream › Presets) lists the parameters this model's API
  takes, shows for each whether it is enforced, removed, a default or the user's, and previews what
  a sample request becomes. A preset that turns Anthropic thinking on cannot also state temperature,
  top-p or top-k, and a preset for an Anthropic model must state the output cap or let users set it.
- OpenCode and Pi configurations no longer offer a reasoning choice on a model whose route's preset
  decides reasoning, nor (OpenCode) on a model that does not reason; the OpenCode configuration
  targets OpenCode 2.4.5. Run `ssai sync` to update a provisioned client.

## [2026.12.35]

### Added

- `ssai run opencode --ui` opens OpenCode's web UI in your browser, with OpenCode's server in the
  sandbox: the agent, and the shell and commands you start from the UI, stay in the project and
  reach only what the run's network profile allows. The browser is signed in with a link that works
  once; Ctrl-C stops the server. On Linux, macOS and Windows, under the native sandbox.

## [2026.12.34]

### Fixed

- On Windows, a sandboxed agent can no longer reach the password of your own OpenCode background
  service, nor the keys of Claude Code's editor extensions. With a global provisioning, the sandbox
  now gets a copy of your OpenCode configuration folder without the service's files; changes made
  inside a sandboxed run to OpenCode's configuration are not kept, and the first sandboxed OpenCode
  run on a computer must start while no other sandboxed run is open. Claude Code's `ide` folder is
  no longer readable by the sandbox, so Claude Code in the sandbox does not connect to your editor.
  Update `ssai` on every Windows computer; on one that ran OpenCode sandboxed, run
  `ssai sandbox revoke --all` once after updating, then change your OpenCode service's password
  (`opencode service set password`).

### Changed

- `ssai-stow audit` gives its answer first, `OK: nothing needs your attention.` or what does and
  who fixes it, with one line per artifact. The VM appliance's operating system is audited on its
  own with `--os`, and `--all` lists every finding. `sbom export` also writes each artifact's VEX
  (OpenVEX) for grype or Trivy. Running the audit from a folder that holds a checkout of the source
  no longer stops on its `.env` (Stowage 0.69.0).

## [2026.12.33]

### Changed

- The Portal Guide is rewritten for people new to Streamscope, in plain English: how the gateway
  works, a ten-minute walk-through from sign-in to a sandboxed session, then each step in detail.
  Every sandbox is described the same way, side by side, and a new section explains how programs in
  a sandbox reach the network (proxy settings, `ssai __connect`, SSH), with examples. Its examples
  come from real runs. It now says that on Linux and FreeBSD a program in the sandbox cannot look up
  names itself, and states two Windows limits: the sandbox can reach services listening on the
  computer, and with a global OpenCode provisioning an agent can read your own OpenCode service's
  password — on Windows, provision OpenCode for the project until a release closes this.
- `ssai` errors lead with what to do when the cause is known — the gateway cannot be reached, the
  organization is unknown or no longer active, the gateway's certificate is not trusted — and the
  full error follows on a `details:` line. `ssai provision` names the variant it writes in plain
  words, and the warning after a sandboxed run says "it" when one destination was refused.

## [2026.12.32]

### Fixed

- On macOS, the native sandbox no longer lets the agent read an SSH key in `~/.ssh` that is not
  named `id_*` (a `deploy_key`, say): as on Linux and FreeBSD, it reads only `~/.ssh/config` and
  `~/.ssh/known_hosts` there. Nor does it read the SSH keys local VM tools keep outside `~/.ssh`
  (OrbStack, Lima, Colima, Vagrant's insecure key), nor a secret folder that is a link (`~/.ssh`
  kept in a dotfiles folder) by its real path. Update `ssai` on every Mac.

## [2026.12.31]

### Changed

- `ssai-stow audit` shows each finding the release's gate accepted as `accepted until <date>:
  <reason>`, and `--fail-on gate` gives that gate's verdict today (an expired acceptance counts
  again); a release before this one records no gate, so `--fail-on gate` refuses it. A Go finding
  whose vulnerable code the program does not link is shown `not affected: code not linked`, from the
  release's signed VEX, and an operating-system package is one finding rather than one per file.
  SECURITY.md describes the check.
- The VM appliance's SSH server offers AES-256 ciphers only: a client limited to AES-128 no longer
  connects. Its journal keeps every service's lines when one service logs heavily. Its OS moves to
  Kairos 4.9.3.
- The OpenTofu package uses the Stowage provider 0.20.0 (install it as the Operator Guide says) and
  VM module 0.7.0.

## [2026.12.30]

### Fixed

- A burst of large model requests no longer takes a gateway past its memory limit while their audit
  records wait to be written to its audit buffer: each record now counts in the request memory budget
  until it is written, and the content it carries takes about half the memory it did. New model
  requests are answered 429 with `Retry-After` while the queue drains, with `AUDIT_FAIL_MODE=open`
  too.

## [2026.12.29]

### Added

- Codex can use the developer's own ChatGPT sign-in through the gateway: a new built-in **ChatGPT
  (Codex) Pass-through** provider, granted to a workspace like any BYOK provider. Provisioned on
  it, Codex keeps its ChatGPT sign-in (nothing to paste) and every request goes through the
  gateway, audited and under its policies. It serves Codex's Responses requests and its model list
  only; any other request on it is refused, never translated. Its address may only be one of
  ChatGPT's own hosts (a regional or government workspace sets its host there). ChatGPT has no
  published API for this: a Codex release may change it, and availability depends on OpenAI.
- On the ChatGPT pass-through, Codex's calls to the ChatGPT account (account checks, plan usage) go
  through the gateway too; ChatGPT's apps, plugins and an organisation's managed Codex settings are
  not available through it. Codex renews a ChatGPT sign-in directly with OpenAI. With `ssai run`
  this is enforced; without it, it is what the configuration asks of Codex.
- A new metric counts the gateway's answers to these calls, and an alert fires when a client asks
  for a path the gateway does not know — a client release that added a new call.

### Fixed

- Codex no longer calls ChatGPT past the gateway. On a machine where Codex is also signed in with
  ChatGPT, it sent that sign-in to ChatGPT whatever provider it used — for ChatGPT's apps, whose
  tool calls never reached the gateway, for its plugins and for account settings. Codex configs not
  on the ChatGPT pass-through now switch apps and plugins off and point those calls at an address
  that never resolves; on such a machine, Codex run directly on a ChatGPT plan past the gateway no
  longer works (`ssai restore` puts the previous configuration back). Run `ssai sync` (or provision
  again) to update an existing Codex config.

## [2026.12.28]

### Fixed

- A route whose model was deleted or disappeared from its server loses its *orphaned* mark once it
  is pointed at another model, and can be switched back on; it used to stay marked whatever was done
  to it. Pointing it at another model leaves it off until you switch it on.
- A model preset's reasoning effort lists every level the providers define (none, minimal, low,
  medium, high, xhigh, max). An effort written in Advanced that the list does not hold stays in
  Advanced, as written, instead of leaving the list blank.
- The route editor lists models only once a server is chosen, and only that server's; changing the
  server clears a model from another one.
- Lists in the console's forms no longer show their values in capitals.

### Changed

- A server with a queue bound or a learned in-flight limit reads *Degraded*, and its endpoint *Engine
  not answering*, while a gateway reading that engine's metrics no longer hears it — an engine
  restarting, for one — even when no request goes there. A server is still *Down* only when its
  replicas are out of rotation.
- The refresh button turns until the page has reloaded; the R key does the same.

### Added

- **Relearn engines** on an LLM server's QoS tab, for engines that now run another model or other
  settings: the gateways forget the in-flight limits they learned about them, and the engine probe's
  suggestion and the dashboard's *queueing from N running* are read from then on. Changing an
  endpoint's URL relearns that endpoint; the load history is kept.

## [2026.12.27]

### Fixed

- A burst of large model requests can no longer run the gateway out of memory. The model request
  bodies a gateway handles share one memory budget, sized from its memory limit (`REQUEST_MEMORY_MIB` sets it): a
  request that would need more than is free is answered with 429 and `Retry-After`, which
  coding agents and the providers' SDKs retry, instead of the gateway restarting and dropping every
  request it was serving. Half the largest body the budget admits also caps the request size limit
  (just under 15 MiB on a gateway with 512 MB of memory, 23 MiB on a 4 GB VM, 30 MiB on a Kubernetes
  replica at its default 1 GiB), so a request at the limit is served beside others; the gateway logs the limit it applies when it
  starts. The budget is charted on every dashboard, with an alert when requests are refused for it.

### Changed

- A token count from a key over its model requests-per-minute limit is refused with 429, as its model
  requests are; token counts still do not count towards the limit.
- The database image takes the newest PostgreSQL 18.7 rebuild.

## [2026.12.26]

### Fixed

- Claude Code requests on an Anthropic route are forwarded as sent again. A mid-conversation system
  message keeps its per-message effort and its turn scope, so a session continued after `/compact`
  is no longer refused with `400 … system content must contain at least one block`. A text's
  citations, a tool call's caller and toolset, a tool result's status and a document's title also
  reach the provider again.
- A turn Anthropic pauses (`pause_turn`, or a server-side compaction) is recorded as **Paused**,
  not as an error. A client of another protocol is told the answer stopped before it was done. The
  usage of every call the provider made for it is billed, and none of it is cached.
- A tool your policy blocks is taken out wherever the request names it, mid-conversation system
  messages included, so the model is never offered it. A system message naming a tool the gateway
  renamed or replaced follows that tool, instead of leaving a name the provider refuses.

### Added

- Token prices can carry a multiplier for Anthropic's fast mode and US-only inference. A request
  using a condition with no multiplier set is billed at the standard price and badged as unpriced.
  Web searches the provider ran are billed per search where the model's rates price them.

### Changed

- **BREAKING**: requests the gateway cannot hold to your policy are refused with 400
  `unsupported_feature` and a message naming them: a message thread (`thread`), a remote MCP server
  the provider would connect to (`mcp_servers`, an `mcp_toolset` tool), a toolset declaration (a
  tool without a name), and a server tool, a toolset or a tool your policy has the gateway run, when
  a system message adds it by its full definition. Declare tools by name and connect MCP servers
  through the gateway.
- **BREAKING**: every request to Anthropic carries the API revision the gateway reads answers in
  (`anthropic-version: 2023-06-01`), whatever revision the client names. The client's
  `anthropic-beta` headers are sent as written; on a route to another provider they are named on
  the **Protocol Translated** chip.
- **BREAKING**: the default request body limit (`MAX_BODY_SIZE_BYTES`) is 32 MiB, up from 10 MiB, so
  the largest coding-agent requests pass. A larger body is refused with 413 `payload_too_large`
  instead of 400. The Operator Guide gives the memory to plan per request in flight.

### Security

- The gateway, admin API and `ssai` CLI build against ecdsa 0.17.1 (RUSTSEC-2026-0675). The flaw
  is in P-521 signing, which Streamscope does not use; the update keeps the dependency audit clean.

## [2026.12.25]

### Fixed

- The server dashboard no longer lists a user whose requests were refused on arrival (a class
  refused rather than queued) among the users who waited longest: a request the gateway never held
  records no wait, on its row and in the dispatch-wait metric's `refused` outcome.
- The tool rules list's activity counts a call a rule stopped in an answer once, not twice, and its
  App filter matches a piece of an app's id or name, as the Tools dashboard's does.
- A modern MCP `subscriptions/listen` that fails because the server's upstream cannot be reached is
  on the audit trail with its error, as every other MCP request is.
- A web fetch checks each redirect against the Web tool's destination lists before following it,
  so a host a list blocks is never contacted; a redirect to a scheme the fetcher does not read or to
  the metadata address is refused before it is followed, with its own reason.

## [2026.12.24]

### Changed

- Built with Stowage 0.64.0 (Go 1.27.5 security fixes in the installer, the front and the backup
  runner). The OpenTofu package uses the Stowage provider 0.18.0 (install it as the Operator Guide
  says) and the VM module 0.5.0.
- Releases are signed with the P-384 release key (`release-2027-p384.pub`) alone; the P-256 key is
  no longer trusted. Check a release's signature with that key and `--signature-digest-algorithm
  sha384`, as the Operator Guide shows.
- The VM is pinned by its ECDSA P-384 SSH host key and serves no P-256 one. The default
  `--ssh-key` is a P-384 `~/.ssh/id_ecdsa.pub`, then `id_ed25519.pub`, then `id_rsa.pub`: a VM made
  with `id_ed25519.pub` by the old default, by an operator who now also holds a P-384
  `id_ecdsa.pub`, is reached with `--ssh-key ~/.ssh/id_ed25519.pub`.
- The installer and `ssai-stow status` warn of a P-256 CA in the certificate chain the front serves
  (Windows distrusts such roots from 2027-02-23, Chrome and Edge refuse such chains from
  2027-03-15), and backups and secret exports warn when every recipient is a classic age key.
- **BREAKING**:
  - An install on a release before 2026.12.10 trusts only the retired key: it upgrades first to a
    release from 2026.12.10 to 2026.12.23, then to this one. A site without internet exports and
    imports that intermediate release with that release's own installer. From this release on, an
    earlier one, signed with the retired key alone, can no longer be named (`upgrade --version`,
    `audit --version`, an OpenTofu `release_version`); the VM's and Kubernetes' `rollback` still work.
  - `vm seed --json` and `vm host-key --json` list the host keys as `host_keys`;
    `known_hosts_line`, `fingerprint`, `public_key` and their `_p384` fields are gone, and the
    installer's machine-readable documents are format 2. A VM pinned to a P-256 SSH host key (a
    `known_hosts` line from a scan) moves its pin to the P-384 key before this upgrade, as the
    Operator Guide says; an ed25519 pin keeps working.
  - OpenTofu: move the root to this package (provider 0.18.0), or a stack tool reading it to a
    version that reads format 2, before a box upgrades to this release: an earlier provider
    refuses the box's status after the upgrade. `release_public_key_files` names
    `release-2027-p384.pub`. A VM is made or restored only from 2026.12.24 or later, and a backup
    restores only onto its own release: upgrade the box and take a backup on this release before
    you rely on a restore with this package.

## [2026.12.23]

### Changed

- Built with Stowage 0.63.0.
- **BREAKING** (OpenTofu, TrueNAS): a root still on the OpenTofu package of 2026.12.21 or earlier
  must not make or restore a VM from the installer of this release or a later one (its
  `installers` digest): that VM's next destroy or restore fails with the VM left running. Move the
  root to this package first, its first apply on its own, as the Operator Guide says; a root that
  already did is saved by the same move.

## [2026.12.22]

### Changed

- Built with Stowage 0.62.1. The OpenTofu package uses the Stowage provider 0.17.0 (install it as
  the Operator Guide says) and the VM module 0.4.0: on vSphere the VM's power goes through vCenter's
  API (7.0 Update 2 or later) whatever release the box runs, and on TrueNAS the VM is stopped before
  a destroy through TrueNAS's API, with no installer on the machine running OpenTofu.
- The database image takes the current rebuild of the official PostgreSQL 18.7 Alpine 3.24 image,
  carrying the fixed OpenSSL and libxml2.
- **BREAKING** (OpenTofu): on vSphere, `power_ctl_path` is gone (remove it from your variables) and
  `VSPHERE_*` must be exported wherever OpenTofu runs, as every plan reads the VM's power (the
  first apply brings a VM powered by hand in vCenter back to `power`); on TrueNAS, a self-signed
  host needs `TRUENAS_INSECURE_SKIP_VERIFY=1` (or `TRUENAS_CA_CERT`) exported beside `insecure`, and
  the first apply after the update must run on its own, with no restore or removal in it.

## [2026.12.21]

### Changed

- Built with Stowage 0.62.0. The OpenTofu package uses the Stowage provider 0.16.0 (install it as
  the Operator Guide says) and the VM module 0.3.0: on vSphere (checked offline only) `power = "off"`
  shuts the VM's guest down and keeps its disk, and a refreshing apply brings the VM back to `power`.
- **BREAKING** (vSphere): a box first made from an earlier release is refused until `power_ctl_path`
  is given: an `ssai-stow` of 2026.12.21 or later on the machine running OpenTofu (Operator Guide).

## [2026.12.20]

### Added

- Pi is a supported client. `ssai provision` and the portal Quickstart configure it for Chat
  Completions (the default, which works with every model), OpenAI Responses, Anthropic Messages or
  Gemini, with the gateway's MCP servers and your local ones: `~/.pi/agent/models.json` lists every
  model your key reaches under one gateway provider, beside your own providers, `settings.json`
  makes the gateway's model the default, and `mcp.json` holds the servers, which Pi's model calls by
  their own names. Its traffic is recognised as Pi by its system prompt. `ssai run` runs it in every
  sandbox, and gives it the ripgrep and fd its search tools would otherwise download from GitHub.
  Every tool's container-sandbox layer now carries fd beside ripgrep and uv: a project prepared
  before notes that its layer lacks a pinned tool until `ssai sandbox prepare` adds it.

### Fixed

- `ssai sandbox exec` starts its command as `ssai run` starts a tool: in the current folder, each
  tool's state where its runs keep it, and on Windows with git trusting the project and your `PATH`
  (`--client <tool>` gives the command the folders that tool's run is given by default). Before, it
  started in the sandbox's home folder, so a tool keeping its sessions per project
  (`opencode session list`) found none of the project's. A file there is now named from the home: `%USERPROFILE%\…` on Windows, `~/…` through
  `sh -c` in the container sandbox.
- A session's title could keep a stray `</context>` from FreeHand's opening context when that
  context held another tool's reminder block: the whole context is now left out of the title.
- A client recognised by its system prompt went unrecognised on the OpenAI Responses API when it
  sent that prompt as a leading system or developer message rather than as `instructions` (both are
  the same instruction to the model): such a request is now recognised by that message.
- FreeHand ran in the container sandbox only headless: an interactive session failed as soon as it
  saved a setting, the first time it asked whether you trust the folder. It now saves in a copy of
  its files that lasts the run, the key in them never stored with the project's state, and your own
  trust answer for the project from your machine carries into the container.

## [2026.12.19]

### Added

- FreeHand is a supported client. `ssai provision` and the portal Quickstart configure it for
  OpenAI Responses, Anthropic Messages or Chat Completions (the default, which works with every
  model), with the gateway's MCP servers and your local ones: `~/.freehand/config.json` names the
  gateway, and the key goes in `auth.json` beside any sign-in or other key you keep there. Its
  download of a public model catalog is switched off. Its traffic is recognised as FreeHand, by its
  User-Agent or, on the Anthropic variant, by its system prompt. `ssai run` runs it in the native
  sandbox; in the container sandbox it must already be in the image and runs headless
  (`freehand -p`). On Windows it runs only inside WSL2. A FreeHand session reads as a conversation:
  its title is your first prompt rather than the `<context>` block it opens with, and its per-turn
  status notes and its call naming the conversation are not taken for your words.

### Fixed

- A Qwen Code session was shown as the continuation of an earlier one whenever Qwen Code recalled a
  memory into it: the recalled text, quoted from an earlier answer, was read as the user's own words,
  so one remembered answer linked dozens of unrelated sessions and titled them `## Relevant memory`.
  Sessions recorded from now on are linked and titled by the prompt; links already recorded stay.

## [2026.12.18]

### Changed

- `ssai` speaks plainly and marks what it prints: `✓` for what is done, `! warning:` for what it
  could not do as asked, `! note:` for what you may want to act on, `✗ error:` for a failure, and
  the sandbox's own lines start with a dimmed `ssai:`. A newer version it did not install reads
  `a newer ssai is available … update with: ssai update` (it named the version as if it had
  shipped), and an update it made ends with `✓ ssai updated to v…`. `--host` appears in a hint only
  when a plain `ssai update` would not reach that gateway (signed in to several, for example). Messages use the portal's words (tool, organization,
  the **API keys** page) instead of internal ones.
- `-v` / `--verbose` works on every `ssai` command and shows the details behind each step (which key
  a tool reuses, where ssai keeps a project's record, the sandbox engine's port, the podman version); without it
  those lines are left out.
- `ssai run` checks for a newer `ssai` after your tool exits, when nothing else checked that day: it
  installs it where your administrator has **Update the CLI automatically** on (the next run starts
  it), and otherwise says it is available. A member who only runs tools stays current.
- The sandbox's report of what it blocked reads `the sandbox blocked network access to …`.
- A new organization's Default Portal & clients profile, and a profile created or reset from the
  seed, has **Update the CLI automatically** on. Existing profiles keep their setting.

### Fixed

- Turning **Update the CLI automatically** on takes effect at the members' next `ssai sync`; a
  `sync` that had already checked for a new version that day waited until the next day.
- `ssai sync` said `ssai forget` removes the files of a tool your administrator no longer offers; it
  stops managing them and leaves the files as they are.

## [2026.12.17]

### Changed

- Every dashboard figure opens exactly the rows it counts, over the window it was counted in: the
  link no longer moves with the clock between loading the dashboard and clicking it. Links that
  opened a different set now open the right one: a cache alias opens the requests it looked up,
  under the mode it ran in; a server opens the requests it served, not those answered from the
  cache; an MCP method's calls open them (a method other than a tool call, a resource read or a
  prompt opened every MCP call); dormant and expiring
  keys open their owner on the Users page (they opened an audit list that could not hold them). A
  figure no list can show links nowhere: the MCP dashboard's Errors by Method, and the panel-wide
  View links of its Top Tools, Top Resources and Top Prompts (their rows keep theirs).
- The Tools dashboard counts a call policy stopped in an answer once, as blocked (it was also
  counted as a call that ran, under its risk), and ranks tools by their calls and blocks together,
  the figure each card shows.
- The Audit list's new **Cache** (served from cache, not served, looked up) and **Cache mode**
  filters, and an LLM server's id, are what a dashboard figure sets; each shows in the filter bar
  while set.
- A dashboard's own app filter (`app_id` on the MCP, A2A, tools and usage analytics) matches a piece
  of the app id or of its registry name, as the lists' does (it matched the exact id).
- Built with Stowage 0.60.0. The OpenTofu package uses the Stowage provider 0.15.1 (install it as
  the Operator Guide says) and the VM module 0.2.1, which plans the restore of a machine that brings
  its own certificate (`tls = "byo"`).
- **BREAKING**: the analytics responses carry each linked figure's `drill_down` — the list it opens,
  that list's query and the count it holds — and the media analytics' `audit_media_type` is removed
  (its value is the media drill's `media_type`).

## [2026.12.16]

### Added

- **`ssai sandbox exec -- <command>`** runs one command as the sandbox runs your tools, to look at
  or tidy what they keep there: on Windows as the sandbox account, in its profile (e.g. to remove
  OpenCode's sessions database); on Linux, with `--client <tool>`, as the tool's agent in the
  project's container sandbox, with its home and state and no network (e.g. to read a log). It
  exits with the command's code. Every CLI should update for it.
- A session's header shows when its model turns ran, first sent to last answered, beside how long
  they took.
- A failed turn in a session shows its error and status on the turn's line, the gateway's message
  below it.

### Changed

- **BREAKING**: the usage breakdown by app (`GET /api/v1/admin/analytics/breakdown?by=app`) names
  the requests no client was detected on `_none` (the exact `app` filter's value for them), where it
  said `unknown`.
- **BREAKING**: the media analytics (`GET /api/v1/admin/analytics/media`) report image variations
  under the direction `variation` (they were `edit`), class a chat request's media by what it is (a
  document or file sent in chat is a new `document` category, no longer counted as an image; an
  image a chat model generated is `image` / `output`), and count a chat request once per kind of
  media it carried; the audit's `media_type` filter `_any`, `image`, `audio` and `video` now also
  list the chat requests carrying that media (they listed media endpoint calls only).
- **BREAKING**: the tool inventory (`GET /api/v1/admin/analytics/tools`) counts a tool policy removed
  from a request in the new `removed_count` / `would_remove_count`, no longer in `blocked_count` /
  `not_applied_count` (calls stopped in an answer). The audit's, the sessions' and the tool-call
  feed's `app_id`, and the LLM audit's `upstream_server`, match a piece of the value, case ignored
  (they matched the exact id or name); a link naming one app uses the new exact `app`.

### Fixed

- The **App** filter of the audit, session and tool-call lists matched only an app's exact id, so
  the name the rows show (`OpenCode`, `Open Code Review`) found nothing: it now takes any piece of
  the app's name or id, in any case, and offers the known apps as you type. The LLM audit's
  **Upstream** filter takes any piece of the server's name, in any case (a server's whole name,
  that server alone).
- A **Media** dashboard figure for images, audio or video sent inside chat requests opened an empty
  Audit list: the Audit's media filter knew only the media endpoints' calls. Each figure now opens
  the rows it counts, and the **Image**, **Audio** and **Video** media filters also list the chat
  requests carrying that media. Image variations are a figure of their own, apart from edits.
- Dashboard figures now open the rows they count: the Overview's **Guardrail** figure counts flagged
  agent (A2A) replies as its list does, and **Alerts** opens major and minor alerts together (a new
  **Major or minor** choice in the Sessions **Alert** filter); the **Experts** dashboard counts and lists
  the header's workspaces; the LLM dashboard's models open the requests that model served without an
  error (new **Served model** / **Requested model** and **No error** audit filters), its clients and
  users theirs (requests with no detected app as "No app detected"), its cache aliases that alias's
  requests; the Media and Users dashboards' users open their media or model requests; the MCP
  dashboard's endpoints, upstreams, users and apps open every request in **Audit**, not only tool
  calls; the **Tools** dashboard opens a tool's own calls (a tool whose name contains another's no
  longer mixes in), its **would block** chip the calls policy would have blocked, and a tool removed
  from requests shows **removed** apart from **blocked** calls (no call to list); A2A operations and
  task states outside the 1.0 vocabulary (`(rejected)`, push-notification configuration) open their
  requests where they answered an error; the **Web** dashboard's hosts and queries open that host's
  fetches and that query's searches exactly; resources, users and API keys open exactly theirs; the
  portal's **Last 7 days** opens the same seven days. The **Tool Calls** risk filter applies to the whole
  list, not only the page shown.

## [2026.12.15]

### Added

- **Video input for chat models that read it**: a video clip a client sends — its bytes, or a
  plain web URL — as a Gemini `inlineData` / `fileData` part or a Chat Completions `video_url`
  part reaches a Chat Completions model declared to take video as a `video_url` part, the form
  llama.cpp and vLLM read (OpenAI's own Chat Completions API has no video input and answers its
  own error), and a Gemini model as its clip. A clip only Google can fetch (`gs://`, a Gemini Files
  API or YouTube URI) and a clip sent to a Responses or Anthropic Messages model declared to take
  video — those APIs have no video input — goes as a marker the request's translation badge names,
  as does a clip's interval and frame rate (Gemini `videoMetadata`), which `video_url` has no place
  for. A model not declared to take video refuses any clip (see Changed).
- A chat message's video clip is stored as video and plays in the session view.

### Changed

- **BREAKING**: a `video_url` part (Chat Completions or Responses), a video or audio clip sent in
  an image or document part (any protocol), a Gemini clip typed in another case (`Video/MP4`), or a
  Gemini `application/*` document other than a PDF,
  sent to a model not declared to take that kind of input, is now refused (400) like any other
  video, audio or document input, where it was forwarded unchecked. If a model you serve reads
  them, turn on its **Video Input** / **Audio Input** / **PDF Input** capability (Gateways → LLM, the
  model's settings).
- Rolling back to an earlier release after this one recorded a chat video clip makes that
  release's audit pages fail to load wherever a request holding such a clip is listed, until you
  roll forward again: the earlier release does not know the clip's kind. Nothing is lost.

- Built with Stowage 0.59.1 (was 0.58.2): the secrets export (`ssai-stow secrets export`) now also
  carries the non-secret inputs, a `byo` front's certificate, key and CA, the client CA and the TLS
  mode, which an install from it takes back — take a new export after upgrading. `vm kit` and `vm host-key` refuse an `--ssh-key` that is not a `.pub`
  file on this machine.

### Fixed

- Stored audio and video showed "Media not available" in Safari and on iOS: the media endpoints now
  answer byte-range requests, which those browsers need to play them.
- A Gemini audio clip typed `audio/mpeg` reached a Chat Completions model in a format it does not
  take; it now goes as `mp3`.
- A Chat `file` or Responses `input_file` part carrying audio or video was refused as "does not
  support PDF/document input": every part is now gated by the kind of media it carries — a clip in
  a document or image part, or in an Anthropic image or document block, needs the model's video or
  audio capability, not its document or vision one.

## [2026.12.14]

### Fixed

- A chat turn's request and response sizes were never recorded: the request size was always
  empty, and a turn that answered only with tool calls had no response size. Both are now recorded
  — the request as the gateway received it, the response as its text plus its tool calls. Turns
  recorded before this release keep empty sizes.

## [2026.12.13]

### Added

- **Hosted prompt-attack detectors for the guardrail**: Settings → Guardrail can call Lakera Guard,
  Azure AI Content Safety Prompt Shields, Google Cloud Model Armor or AWS Bedrock Guardrails instead
  of a self-hosted classifier. The vendor's own policy decides what is flagged; its credential is
  stored encrypted, never shown again, and only ever sent to the endpoint host it was entered for —
  changing the URL's host or the protocol asks for it again. **Test Classifier** runs against the
  vendor too. A vendor answer that cannot say whether it screened for a prompt attack is a detector
  failure, decided by the fail mode, never a pass.
  Rolling back to an earlier release while a hosted detector is selected leaves the guardrail without
  a classifier (that release does not know the protocol) until you select one it knows.

### Changed

- Built with Stowage 0.58.2 (was 0.58.1): its own release checksums are now signed with an ECDSA
  P-384 key and SHA-384; installs and upgrades are unchanged.

## [2026.12.12]

### Added

- **Settings → Guardrail → Test Classifier**: calls the organisation's classifier the way screening
  does and shows the model it serves, its labels, how text is cut for it, and the score it gives a
  harmless and an injection sample — with a warning when the positive label is not one the model
  emits, a sample lands on the wrong side of the threshold, or the endpoint does not describe itself.

### Changed

- The prompt-injection guardrail sizes what it sends from the classifier itself. A Text Embeddings
  Inference classifier (such as the classifier extension) is read for its limits and labels, every
  chunk is counted in its tokens before it is sent, and text denser than ordinary prose (hex,
  base64, CJK, emoji) is cut smaller at the classifier's own token boundaries — never cut short by
  the classifier, refused, or timed out into the fail mode. A screening round reads at most what the
  classifier gets through in 25 seconds; what it cannot read is reported as an incomplete scan (and,
  when the cause may not hold next time — the classifier failing, the round's budget, a refusal —
  screened again on the next request), never passed as clean. A classifier that does not describe
  itself is sent the same fixed chunks as before. A long page on a two-CPU classifier is now read in
  up to 25 seconds where it used to time out; give the classifier more cores where pages are long and
  the guardrail enforces.

## [2026.12.11]

### Added

- Each release publishes its OpenTofu roots, signed, as `ghcr.io/norvexlabs/streamscopeai-opentofu`:
  a complete root per platform (TrueNAS SCALE; Scaleway and VMware vSphere, checked offline only)
  that makes the VM and installs the release on it, and the install's settings (TLS mode, names,
  inputs) as a module a root of your own can source by digest. See the Operator Guide, "The release's OpenTofu package".

### Changed

- Releases are published with Stowage 0.58: `ssai-stow`'s SSH to a VM trusts the VM's pinned host
  key alone.

## [2026.12.10]

### Added

- MCP access tokens are signed with ECDSA P-384 (`ES384`, CNSA 1.0) over a per-tenant key of its
  own; the key set at `jwks_uri` publishes it beside the P-256 key, and
  `resource_signing_alg_values_supported` lists `ES384` and `ES256`. A token signed `ES256` before
  the upgrade stays valid until it expires, and MCP clients need no change. **BREAKING** only for
  a resource server of your own that verifies our tokens with `ES256` alone allowed: allow `ES384`
  too. On Kubernetes, during the rolling upgrade itself, a replica still on the previous release can refuse
  a new token, so a client may be asked to sign in again once; after a rollback to the previous
  release a new token is refused until the client refreshes it, which it does on its own.
- The VM and the Docker deployment upgrade their TLS front and installer:
  - the front also offers the P-384 key exchange (`secp384r1`), so a client held to CNSA's curve
    connects; nothing is removed, and every client served before is still served;
  - a new install in the `internal` TLS mode gets an ECDSA P-384 local CA named for itself alone
    (`streamscopeai Local CA <year> <ID>`), which Windows no longer confuses with another
    "Caddy Local Authority" root; an existing install keeps its root, its name and its members'
    trust; such an install restarts its front once during the upgrade;
  - backups and the secrets export take post-quantum age keys (`age1pq1…`, from
    `age-keygen -pq`); a list mixing them with classic keys is refused, and `restore` reads
    archives of both kinds;
  - the VM serves an ECDSA P-384 SSH host key beside its ed25519 one (`vm host-key --json`:
    `known_hosts_line_p384`); an ed25519 pin keeps working.
- Releases are verified against a second, ECDSA P-384 signing key as well as the current one:
  this release is still signed with the current key. A later release will be signed with the new
  key only, and an install must upgrade through this release (or a later one listing both keys) to
  accept it.
- Kubernetes: cert-manager certificates get an RSA-3072 key (cert-manager's default was
  RSA-2048); each is re-issued once on upgrade.
- `SECURITY.md`: how to report a vulnerability privately, which release receives fixes, and how to
  verify a release.

### Fixed

- A database connection string with `sslmode=require`, `verify-ca` or `verify-full` now connects
  over TLS: the control API was built without TLS to PostgreSQL, so a managed database that
  requires encryption refused it at start. With no `sslmode`, a database that offers TLS (such as
  CloudNativePG) is now reached encrypted, unverified, as libpq's default does. **BREAKING** for
  some external databases — there is no retry without TLS: one that offers TLS yet fails the
  handshake, or admits the role only without TLS (`hostnossl`), now refuses the start; add
  `sslmode=disable` (or fix its TLS) before upgrading.

## [2026.12.9]

### Added

- A gateway names the oldest `ssai` it still supports, and refuses an older one with a message that
  says to run `ssai update` — a message every `ssai` since 2026.11.30 already prints, so a machine
  that never updated learns why a command fails instead of meeting an unexplained error. In a
  terminal, `ssai` now offers to update from a gateway it is signed in to and then runs the command
  again; in a script or a CI job it stops with exit code 4 and prints the
  `ssai update --host <gateway>` line. Updating, and signing out, are never refused.
  `GET /api/v1/cli/version` publishes the oldest supported version as `min_version`.
- **Update the CLI automatically**, a Portal & clients profile switch beside **Allow session
  export** (off by default): the members' `ssai` installs each newer version the gateway ships on its
  next `provision` or first `sync` of the day without asking, and when the gateway no longer supports
  it, updates and runs the command again without a question (`ssai run` instead warns and starts
  the tool on its recorded access).

## [2026.12.8]

### Fixed

- The container sandbox starts the agent only once each of a devcontainer's compose services has
  stayed up for a few seconds: a service that crashes just after it starts, or one caught running
  inside a restart loop, no longer counts as ready.
- A gateway's first server errors of its own after it starts are now counted by the availability
  recording rules, the burn alerts and the dashboards' "Server errors we cause": the series exists
  at 0 from start-up, where the first errors used to create it and went uncounted.

## [2026.12.7]

### Added

- Session export: **Export** on a session's page, in the console and in the portal, downloads the
  session and its linked sub-agent and continuation sessions as one JSON document, at one of three
  levels — **Full**, **Redacted** (the names of users, workspaces and keys, and tokens and keys found
  in the text, replaced by pseudonyms stable within the one export; personal data in the text is
  kept — it is not anonymised) or **Metadata** (no content, only what happened, when, the tokens, cost
  and status). Media is exported as its fingerprint and size, never its bytes; a document over
  16 MiB is refused. Every export is recorded in the admin or portal audit with its level. Members
  can export only where their Portal & clients profile turns on the new **Allow session export**
  switch (off by default) for every workspace they act in, and never get the raw wire form.

### Changed

- The installer's own front and backup services carry the current BusyBox, and the VM appliance runs
  on Kairos 4.8.

## [2026.12.6]

### Changed

- The Kibana, Grafana and Zabbix monitoring dashboards open on **Essential**, which answers one
  question: does something need action now? Eight tiles — gateways reporting, server errors the
  gateway causes, requests it slows, audit records lost, the fullest audit buffer, the oldest
  gateway configuration, the control plane and database connection waits — each with its limit
  written on it, turning red at the limit of a critical alert (database waits, whose alert is a
  warning, only amber). Under them, requests by result and latency. It replaces the Overview. On
  Zabbix it is the first page of each template, for one replica, with that service's tiles.
- The Gateway dashboard groups its charts by question — traffic & errors, latency & queueing,
  providers, audit & sync, tools, resources — and adds **Failures by kind**, the failure reasons in
  five groups. Zabbix items carry short names (`Requests: 5xx /s`): a global Zabbix dashboard that
  selects items by their earlier names must be updated, and one built on
  `streamscope.proxy.calc.audit_lost_1h` or `streamscope.admin.calc.gateways_synced` (both
  removed; audit losses are `streamscope.proxy.calc.audit_lost_10m`) must move off them.
- A colour on a dashboard tile always means a status; a tile that is only a count is neutral.
- The alerts for a service that reports no metrics (`StreamscopeGatewayMetricsAbsent`,
  `StreamscopeAdminMetricsAbsent`) are critical: no replica of the service is reporting. A Zabbix
  host whose own metrics stop still raises a warning.
- A model preset on a vLLM server says that a field left blank falls back to the model's own
  recommended sampling.

### Fixed

- Kibana dashboard tiles were coloured by subsystem, so a tile could be green while its value was
  bad (gateways in sync at 75 %).
- On a new Zabbix host, the error-budget triggers were unsupported until the first hour of trends was
  stored; they now stay OK until there is data to judge.

## [2026.12.5]

### Added

- Zabbix templates for the gateway and the admin API (Zabbix 7.0 or later), published beside the
  Grafana and Kibana dashboards: one host per replica reads its metrics address, with the same
  Overview and per-subsystem pages as a template dashboard, percentiles calculated from the
  histograms, and triggers for every Streamscope alert of the Prometheus rules, each tagged with the
  alert's name and linking its runbook in the Operator Guide.

### Security

- The gateway, admin API, console and provisioning images carry BusyBox 1.37.0-r32 (CVE-2026-140044)
  and OpenSSL 3.5.10 (CVE-2026-107493, CVE-2026-107494, CVE-2026-121482, CVE-2026-124709 and
  CVE-2026-84786).

## [2026.12.3]

### Added

- MCP servers can be written **off**: `ssai provision --mcp-disabled <slug>` and
  `--local-mcp-disabled <slug>` (and an On/Off switch per server in the Web Quickstart) list a
  server in the client turned off, for the developer to turn on there. Each client template
  declares how its client holds a server off; a client that cannot is given the server on, and the
  CLI and the Quickstart say so. A server the developer turns on or off in the client stays as they
  left it through later runs, and `ssai provision` with no MCP flag keeps each server's state.
- Project network profiles: a repository may define profiles in `.streamscopeai/network.json`
  (named `project:<name>`), and its `sandbox.json` may name one. Because a clone brings those files,
  a profile wider than the gateway alone is applied only once the developer approves it on their
  machine (`ssai network trust`, or `ssai run --trust-network`); a run is refused, showing what was
  added, as soon as the profile allows more than was approved.
- The container sandbox trusts the certificate authorities your machine trusts everywhere: in the
  image's own store (added with its distribution's tool), for the engine inside, and in every
  container that engine starts (`docker run`, compose, Testcontainers, kind nodes); `--ca-file` and
  a captured gateway certificate are added to the same places when the run starts.
- ripgrep 15.1.0 and uv (pinned, checked against their checksums) in every container sandbox image,
  last on the tool's `PATH`; OpenCode on the native sandbox gets the pinned ripgrep too, instead of
  downloading its own. A tool that cannot be downloaded is left out, said, and tried again a day later.
- `ssai sandbox prune --home` and `--engine` free the container sandbox's per-project home and
  engine volumes.

### Changed

- OpenCode in a project with its own config folder: the commands that manage its background
  server keep your home directory's config, so that server's password never lands in the project,
  and the others get the project's config — under `--sandbox off` and `--sandbox docker` started
  with their own private server (`--standalone`). `ssai provision` keeps that folder's server
  settings file out of git, and `ssai run` and `ssai status` name one already there.

## [2026.12.2]

### Added

- Kibana dashboards for the gateway's and the admin API's Prometheus metrics, published with the
  documentation beside a catalog of every series (its type, unit, labels and meaning): an Overview,
  a Gateway and a Control plane dashboard, one section per subsystem. Import them from Stack
  Management → Saved Objects; they read the Elastic Agent Prometheus integration (or Metricbeat's
  `prometheus` module) with typed metrics and counter rates.
- Prometheus recording rules and alerts, published with the monitoring documentation with unit
  tests: multi-window, multi-burn-rate alerts on two objectives (the gateway's own server errors,
  and its overhead), and alerts on lost audit records, an audit buffer near its ceiling or not
  draining, stale gateway configuration, a degraded admin API, a stalled background worker, open
  breakers, capacity refusals, database connection waits, memory near the limit, restarts and more
  — each with a runbook in the Operator Guide.
- Kibana alerting rules for the Overview's critical tiles (audit records lost, a degraded admin
  API, stale gateway configuration, the gateway's own server errors), created and kept up to date
  through Kibana's alerting API by a script published beside them.
- Grafana dashboards (Overview, Gateway, Control plane) for a Prometheus data source, charting what
  the Kibana dashboards chart.
- Kubernetes: `metrics.prometheusRule.enabled` renders the alert rules as a `PrometheusRule`, and
  `metrics.grafanaDashboards.enabled` the Grafana dashboards as ConfigMaps for Grafana's dashboard
  sidecar.
- Kubernetes with CloudNativePG: `postgres.cnpg.monitoring.enablePodMonitor` scrapes the database's
  own metrics through a `PodMonitor`; the alert rules carry PostgreSQL alerts for it (and for
  `postgres_exporter` in front of a managed database).
- New gateway metrics: time to the first token of streamed answers, the tokens the providers
  counted (input, output, cache read and write, reasoning), response-cache hits and misses, the
  inference-engine reads (answered, not an engine, failed) and the endpoints whose engine has gone
  quiet, the learned in-flight limits by state and the decisions they took, upstream breakers open
  or on trial and their transitions (a failed trial included), users the session tracker evicted at
  its limit, the audit buffer's size against its ceiling and the records evicted at it, and the
  built-in web fetches' memory, refusals and extraction queue.
- New admin API metrics: request latency, the database pools' ceiling, the audit shares gateways
  sent and what became of them, gateway replicas live and holding the current configuration, which
  replica runs each background worker and when it last finished, and container CPU and memory.
- Every request the gateway serves — model, media, MCP and A2A — is counted once when it ends (a
  stream at its last byte), in `streamscope_proxy_request_outcomes_total{surface, class, origin,
  reason}`: the status class the client got, whose doing the end was (served, the gateway, the
  upstream, the client) and why — refusals before anything is sent (authentication, rate limits,
  budgets, dispatch refusals, policy blocks), upstream errors, timeouts and unreachable upstreams,
  a tool's own reported failure, and clients that went away. An MCP or A2A JSON-RPC error answered
  with HTTP 200 is counted with its own reason, and an error an MCP server answered is the server's
  whatever its JSON-RPC code. `streamscope_proxy_requests_total` now counts every
  surface's arrivals by `surface`, so arrivals minus outcomes is what is in flight. Beside them,
  `streamscope_proxy_request_duration_seconds{surface}` times each request from its arrival to its
  last byte, and `streamscope_proxy_mcp_operation_duration_seconds{mcp_method, error_type}` times
  each MCP request to its final answer; an MCP notification channel held open is counted but not
  timed.
- The upstream latency, the time to the first token and the token counts carry the provider the
  request went to (`provider`: the provider kinds the gateway knows, `other` for the rest). The
  latency and the first token leave out answers served from the response cache and exchanges an
  inline gateway forwarded and had analyzed; the tokens of an analyzed exchange still count.
- The admin API's metrics answer on a degraded boot too, with `streamscope_admin_degraded` at 1 —
  alert on it — and new metrics for how long a request waits for a database connection and the
  waits that timed out, per connection pool.
- Admin API metrics for sign-in attempts, `streamscope_admin_auth_attempts_total{method, result}`:
  console and portal passwords, identity-provider sign-ins, the claim exchange, automation keys and
  the CLI's and MCP clients' token requests, each counted once as accepted, refused, rate limited or
  not checkable — with no label naming who tried, from where, or for which organisation.
- Gateway metrics for how long each request to a capacity-limited endpoint waited at the dispatch
  gate, `streamscope_proxy_dispatch_wait_seconds{outcome}` (dispatched or refused; zero for one sent
  at once).
- Gateway metrics for configuration sync: the configuration bodies a gateway refused,
  `streamscope_proxy_config_refused_bodies_total`, and `streamscope_proxy_config_restart_pending`,
  1 while central settings it received wait for its restart.
- Gateway metrics for the notification streams it holds open to MCP servers:
  `streamscope_proxy_mcp_listener_reconnects_total{result}`, each connection that ended (cleanly,
  failed, refused by the egress list — each retried — or a server offering no stream).
- Gateway metrics for the built-in web tools: `streamscope_proxy_web_operations_total{operation,
  result}`, each search and fetch by how it ended (ok, or its audit category: a bot wall, an
  address not allowed, a page too large, the fetch memory busy, …).
- Admin API metrics for the analysis agent and notifications: how many sessions the agent has yet to
  read in the organisations it runs now and the age of the oldest, its calls to the judge model by result, and the notifications
  dispatched, delivered or failed. Which replica runs a background worker is checked against the
  database, so a lock lost with its database session no longer reads as held, and each worker's
  configured cadence is a metric, so a stall alert follows the intervals you set.
- The Platform Overview says, per edge and for the period shown, when audit records were lost —
  dropped on a full audit queue, or evicted from a full audit buffer — and when requests waited for
  audit room.
- The Platform Overview's Response Cache panel shows each edge's hit ratio since it started.
- A server's endpoints show *Trial request* when every gateway that took one out of rotation is
  sending it the one request whose answer puts it back, and a bring-your-own-key pass-through
  server's endpoint now shows its breaker too: a pass-through host no gateway can reach reads the
  server as down instead of healthy.
- A server's dashboard charts the prompt and answer tokens of the requests that finished, per
  second, for an engine that publishes them.

### Changed

- **BREAKING** (metric names): the dispatch gate's four refusal counters are one,
  `streamscope_proxy_dispatch_refused_total{reason}` (`shed`, `queue_timeout`, `gateway_saturated`,
  `shutting_down`, `superseded`), and a refusal during shutdown is now counted;
  `streamscope_proxy_uptime_seconds` and `streamscope_admin_uptime_seconds` are removed — read the
  standard `process_start_time_seconds`, which both services now export;
  `streamscope_proxy_content_bytes_shipped_total` is now
  `streamscope_proxy_content_shipped_bytes_total`; `streamscope_proxy_responses_total` and
  `streamscope_proxy_errors_total` are removed — read `streamscope_proxy_request_outcomes_total`,
  which also counts the requests refused before they were forwarded; the latency measured from the
  forward, `streamscope_proxy_request_duration_seconds`, is now
  `streamscope_proxy_upstream_duration_seconds{provider}`, and the old name now times a request from
  its arrival.
- A server's **Time between tokens** card now draws each engine's median time between tokens — the
  figure a learned limit and its token-latency target act on — with the target beside it; the
  average, which the pauses for new prompts inflate, moves to the tooltip. The KV cache's value now
  names the cache's size in tokens (and the engine's data-parallel ranks), and **Learned limit: what
  it did** counts the restarts after idle.

## [2026.12.1]

### Added

- The container sandbox now keeps what Goose, Crush, Continue, Mistral Vibe and Aider save between a
  project's runs too, in the same volume per project and tool as the other tools. Goose, Vibe and
  Aider read the gateway's settings as environment variables, above their own configuration files
  (Goose's MCP extensions sit below yours); Crush reads them as its system configuration, under every
  Crush configuration of yours; Continue gets its whole provisioned file, read-only. The gateway's
  key never lands in the volume.

- In the container sandbox the agent's commits carry your git identity (`user.name` and `user.email`
  as your global git configuration gives them in the project), as in the Windows sandbox: Aider no
  longer stops at start in a repository that sets no identity of its own. An identity the
  repository sets still wins.

## [2026.11.104]

### Added

- The container sandbox (`ssai run --sandbox docker`) keeps what Claude Code, Codex, Gemini CLI, Qwen
  Code, OpenCode and Open Code Review save — settings, trusted folders, the MCP servers you add,
  sessions (`/resume`, `--continue`), memory, skills and plugins — between a project's runs, under
  another image too, in a volume per project and tool, never in your home directory. The tool reads
  the gateway's part of its provisioned configuration above its own settings (Open Code Review, whose
  file outranks every setting, its whole provisioned file, read-only), and the gateway's key never
  lands in the volume. A project is a provisioned project's folder, else
  the folder you run in. `ssai sandbox prune` keeps this state; `--state` removes it too, and
  `--state --client <tool>` that tool's state alone.

## [2026.11.103]

### Fixed

- An Anthropic client's web tool domain lists now mean what they say. A `blocked_domains` entry
  with an empty label (`.evil.com`, `evil..com`) or a scheme typed with one slash
  (`https:/evil.com`) is refused as invalid, where it used to block nothing; a path entry written
  with non-ASCII text, a space, `..`, a backslash or lowercase escapes matches the address it names;
  a path entry carrying `://` later in its path (`web.archive.org/web/*/https://example.com`) is
  accepted; and an `allowed_domains` entry with a port lets through that port only.

- A network profile of yours that shadows a preset by extending its own name no longer refuses every
  run as a loop once your administrator withdraws that preset: a default reaching it falls back to
  the gateway alone, as for any other withdrawn preset, and says so.

- A sandboxed agent can no longer replace the program of Claude Code's native install: the folder
  where it keeps its versions (`~/.local/share/claude`) is read-only in the native sandbox, even to
  a folder `--sandbox learn` recorded, so the program you next run outside the sandbox is the one
  you installed. Update Claude Code outside the sandbox.

### Added

- When a sandboxed run ends, `ssai run` names every setting the run changed that can make a tool
  run a command the next time it starts, sandboxed or not — hooks and the hooks folder's scripts,
  MCP servers' commands, plugins and extensions, permission to run commands without asking — in
  the tool's settings in your home and in the project's, so you can look at them before running
  the tool outside the sandbox. It names the setting, never its value.

## [2026.11.102]

### Added

- `ssai network lists` shows every destination list your administrator defines — its handle,
  entries, and which of the workspace's profile and the presets allow or block it — so a profile of
  your own in `network.json` can name the lists it reuses. `ssai network list` says how one of
  yours builds on the profiles it shows.

### Fixed

- Downloading `ssai` through the console's address (`curl <console>/api/v1/cli/install.sh | sh`) no
  longer fails over a slow link: the download was cut after 30 seconds, and the installer then
  refused it on its checksum. Only the wait for the server's first answer is bounded, and a
  download ends when its client leaves or the server stops sending.
- A token exchange — for a cloud server whose credential is exchanged for one (Vertex AI, Microsoft
  Entra), when saving it or before a request, and when renewing a member's MCP sign-in — could fail
  as "could not be reached" when the identity provider had just closed the connection the gateway
  kept from its previous exchange. A token exchange now opens a connection of its own each time.

## [2026.11.101]

### Changed

- A Claude Code configured for the gateway is told its conversation's context window (the smaller of
  the default and plan models') and, when it is lower than Claude Code's own 32,000, an output cap:
  the models' own, at most a quarter of their window. For a model it does not know, Claude Code assumed a 1M-token window and asked for
  32,000 output tokens on every call, so on a small self-hosted model it overran the window and
  compacted again and again.
- The Dashboard's expiring-credentials tile is now **Expiring keys**: it counts every unrevoked key
  of the organisation, gateway and automation keys alike, expired or expiring within 7 days, and
  opens the Keys page on its new **Expired or expiring keys** status. A key made to last less than
  the window (a per-run CI or CLI key) is not counted, as the expiry notifications leave it out. The
  workspace selector no longer narrows the tile, and it no longer counts MCP sign-ins, which the
  gateway renews on its own.
- An automation key (`ak-`) coming due raises an expiring-key notification, as a gateway key does.

### Fixed

- The Dashboard's expiring-credentials tile opened a page that does not exist.
- A workspace could be granted a pass-through whose server is off through the API; the grant is now
  refused (`passthrough_server_off`). A grant made while the server was on is kept, and does nothing
  while the server is off.
- A Claude Code compaction whose answer opened with its analysis (or with the model's reasoning
  written as text) was not linked to the conversation it continues.

## [2026.11.100]

### Added

- **Fetch Max Content** (Web settings, 100,000 characters by default): one web fetch never hands the
  model more of a page than that, whatever it asks for, and says where it was cut (and, to a tool
  that can ask for a start position, where the rest starts). A long page could fill the model's
  context and fail the turn.
- A substituted Anthropic web fetch honours the client's `max_content_tokens`, at about four
  characters per token; a value that is not a positive whole number is refused with a 400, as
  Anthropic refuses it.

### Changed

- The web fetches a gateway has in flight share a bounded amount of its memory (96 MiB by default,
  `WEB_FETCH_MEMORY_MIB` in Settings → System), counted from the bytes each has received: a fetch
  that would need more than is free is answered `too_many_requests` at once, and a page larger than
  the whole budget is refused as too large.
  Many large pages fetched at once could take a gateway past its memory limit, and down for every
  organisation it serves.
- Page extraction runs on a fixed set of threads, which keeps a gateway's memory under a burst of
  fetches at about two thirds of what it reached.

### Fixed

- With a web search substitution rule on, a non-streaming Anthropic answer that ran a search now
  carries the round's signed thinking before the search, as a streaming one does; a manual-thinking
  model's next turn lost it.
- With a web search substitution rule on, an OpenAI Responses client (Codex) that sends back the
  search call it was given for a search the gateway ran is passed on: the call is put into the
  conversation as marked text naming the search. It was forwarded to an OpenAI provider, which never
  issued it, and dropped on any other.

## [2026.11.99]

### Added

- With a web substitution rule on, the gateway honours the limits an Anthropic client sets on its
  server-side web search and web fetch tools:
  - `max_uses`: a call past the number the turn allows is answered `max_uses_exceeded` and not run;
  - `allowed_domains` / `blocked_domains`: search results outside them are left out and a fetch outside
    them is refused `url_not_allowed`, after the organisation's own destination lists, each recorded
    on the web audit row.

  A tool definition naming both domain lists, or a malformed entry, is refused with a 400, as Anthropic
  refuses it.

### Changed

- The **Server Tool Substituted** badge of a substituted Anthropic web fetch now names `url_sources`
  when the client left it unset: Anthropic then fetches only a URL that appeared earlier in the
  conversation, a check the gateway's fetch does not make.
- The database image takes the current rebuild of PostgreSQL 18.7.

## [2026.11.98]

### Fixed

- With a web search substitution rule on, an Anthropic client that declared Anthropic's server-side web
  search can go on with its conversation: the search blocks it sends back are put back as the search the
  gateway ran and the results the model read. Until now its next request was refused by an Anthropic
  provider, and the results were lost on any other.

### Changed

- When the model calls a web tool the gateway runs in the same turn as one of the client's own tools, the
  gateway no longer runs it: the call is held back, and the model asks again once it has the client's
  results. Nothing is kept between requests for it, so the conversation reads the same on every replica.
- A web fetch the gateway runs for an Anthropic client's server-side fetch tool reaches the client as
  Anthropic's web fetch result, the page as a text document, rather than as a search result.

### Removed

- **BREAKING** (Web settings API): the `mixed_pending_cache_ttl_seconds` setting and its
  **Mixed-Pending Cache TTL** field are gone; nothing is kept between requests any more.

## [2026.11.97]

### Changed

- A web fetch answered by the challenge or refusal of a recognised bot-protection service in front of
  the site (Cloudflare and AWS WAF among them) is no longer delivered as if it were the page, whatever its
  status: the model is told which service answered, and the audit records the call as
  `bot_challenge`.

## [2026.11.96]

### Changed

- After an update from a release before 2026.11.95, `ssai` no longer reads the answer it recorded there
  about what a workspace offers: the next `ssai run`, `provision` or `sync` asks the gateway again. Until the gateway has
  answered once, a run made offline reaches the gateway only, but does not apply the workspace's
  client list, its required sandbox or its turning the container sandbox off.

### Fixed

- On Linux, `ssai provision` and `ssai sync` no longer fail at random with "template render failed …
  stack limit reached".
- When a sandboxed run is refused a name that one of your network profiles allows but that resolves only
  to this machine, its last line now says to allow the address itself, instead of suggesting the name
  you already allowed.
- A recorded answer about what a workspace offers that `ssai` cannot read is now said once, rather than
  ignored silently.
- Two administrators saving one Portal & clients profile at the same time each see their own change in
  the audit log, and a reset to the seed made beside a destination list's deletion no longer fails.

## [2026.11.95]

### Added

- Sandbox network profiles. What `ssai run` lets an agent reach besides the gateway is now a named
  profile: the lists it allows, the lists it blocks, and its own entries — a destination passes when
  something allows it and nothing blocks it. The workspace's profile is the lists its Portal & clients
  profile attaches, as before, and stays the default. Beside it, an administrator offers **network
  presets** (the **Sandbox** section of a Portal & clients profile), and a developer keeps profiles of
  their own in `network.json` (unless the administrator turns them off): each **inherits** the
  workspace's or a preset — its allows and blocks plus its own, a block always winning — or stands
  alone. A run picks `--network <name>`, then, for the container sandbox, `network` in the project's
  `sandbox.json` (`gateway` only), then the developer's own default, then the workspace's. `ssai network list`, `show`
  and `check <host>` say which profiles a run may pick, what one allows, and the verdict on a
  destination with what decided it. When a developer's own profile refuses a destination, the run's
  last line names the entry to add — or, when a block refused it, says so: no allow undoes a block.
  A project's `sandbox.json` names only `gateway`: it narrows a run, never widens it.
- An **Internet** list, seeded: every public address and nothing private (`@internet`, a new kind of
  entry). A new profile allows it. The Web tool does not take a list holding `@internet`, which it
  would read as refusing every site.
- Every destination list has a **handle** — the name profiles use for it: a seeded list's key, else one
  given when the list is created or made from its name. It never changes; deleting a list an
  administrator created frees it. A list shows the presets naming it among where it is used.
- A project's `sandbox.json` holding only `network` names no image: the workspace's default container
  image applies.

### Changed

- **BREAKING** The sandbox's **Network** setting (Internet / Allowed lists only / Gateway only) is
  replaced by the lists themselves. A profile set to **Internet** gets the **Internet** list attached as
  allow and keeps its blocked lists: it reaches what it reached, except a private address range it
  reached because the **Internal networks** list was detached or edited — Internet leaves every private
  range out, so attach a list naming those hosts to reach them again. A profile set to **Gateway only**
  keeps its blocked lists, and the lists it allowed move to a preset named `allowed-lists`. An
  organization that already had a list named **Internet** gets no seeded one, and its profiles set to
  Internet keep only their lists: attach one that allows what they should reach. A request still sending
  the sandbox's `network` setting is refused.
- **BREAKING** The gateway's guard on outbound requests also refuses IPv6 site-local addresses, the
  local-use NAT64 prefix `64:ff9b:1::/48` and an IPv4-translated internal address; the seeded
  **Internal networks** list names those ranges too, and **Internet** leaves them out. On an IPv6-only
  network whose DNS64 translates into the local-use prefix every public name resolves inside it: list
  `64:ff9b:1::/48` on each egress list the deployment uses (Settings → Egress), and for the sandbox
  attach a list allowing `[64:ff9b:1::]/48`.
- **BREAKING** Every existing Portal & clients profile lets its developers add network profiles of
  their own, and a standalone one is not bound by the profile's blocked lists. To keep the blocks
  binding on every run, turn **Let developers add their own network profiles** off on the profile.
- **BREAKING** `ssai` before this release cannot read what a workspace now offers: `ssai provision` and
  `ssai sync` fail, and `ssai run` keeps the answer it recorded before, until `ssai update`.
  `--network` names a profile (`gateway` and `policy` keep their meaning).

## [2026.11.94]

### Changed

- The built-in `web_fetch` reads a page as a person would: its main content as markdown (headings,
  lists, tables, code and links kept; navigation, menus, footers, cookie banners, scripts and, as far
  as the page itself shows, text it hides left out; images never written), under a few header lines giving its title, address, date and
  language. A page is read in the character set it declares, and a page built by JavaScript in the
  browser says so. **BREAKING** for a client reading `/mcp/web` itself: `web_fetch` now answers this text,
  no longer a JSON object of the result.
- A fetched page that answers with an error status (404, 500, …) is no longer handed to the model as
  content: the model is told `url_not_accessible` with the status, and the audit row records it. A file
  that is not a web page or text (a PDF, an image, an archive) is refused as `unsupported_content_type`,
  without being downloaded.
- The page's title, date and every address it went through are scanned by the guardrail ahead of the
  page's text, so on a long page they are never past the part the scan covers.

## [2026.11.93]

### Added

- On the VM appliance, the sources SSH accepts can be changed after install: `ssai-stow ssh-allow set
  CIDR,…` replaces them, and the change is undone unless `ssai-stow ssh-allow confirm`, run over a new SSH
  connection, keeps it within its window (`--revert-secs`), as for a network change; `ssai-stow ssh-allow`
  shows them and what set them, and `ssh-allow revert` undoes a change at once.
- In the `acme` and `dns-cloudflare` TLS modes, every backup (VM appliance and Docker) also holds the
  front's ACME account and certificates, and restoring it onto a machine rebuilt from the secrets export
  puts them back, so a rebuild no longer asks Let's Encrypt for them again (it allows 5 duplicate
  certificates a week). A backup taken before this release restores as before.

### Changed

- A machine rebuilt from the secrets export in the `acme` or `dns-cloudflare` mode keeps its front
  stopped, its routes not served, until the restore brings its certificates back (or `provision` ends the
  wait); `status` says so.

### Fixed

- A new VM appliance's first boot no longer stays in its recovery system when the disk's automatic reset
  runs before the partitions are all recorded (`EFI partition not found`; seen on some clouds). This takes
  this release's disk images.
- On the VM appliance, a rollback or a failed upgrade's fallback no longer keeps a service of the newer
  release; an upgrade refused before it changed anything no longer blocks `rollback` and the next `upgrade`
  until a reboot.
- On the VM appliance, `network confirm` is refused once the change's window has ended and its undo failed,
  and the undo is tried again, rather than keeping a change its window had already ended.

## [2026.11.92]

### Added

- **BREAKING** for tool-policy enforcement: a tool-policy profile now runs in **Observe** or
  **Enforce**. In Observe, a block or rewrite rule that matches is recorded — the audit entry says
  **Would block** or **Not applied** and names the rule — and the call goes through as sent, on
  model tool calls, MCP requests and agent calls alike; in Enforce the same rules refuse and
  rewrite. Classify rules and web substitution act the same in both. **Every organisation's tool
  policy is in Observe after this update, and a new one starts there**: nothing is blocked or
  rewritten until an administrator switches its profile to Enforce, at the top of the profile's
  page (the console confirms how many rules will start acting). A Layered profile follows the
  Default's mode unless it sets one; profile cards and the workspace picker mark an observing
  profile, and the banner on an observing profile links to the requests recorded as not applied.
- The Audit and Sessions lists filter by badge, in the console and the portal: **Badges** lists
  the requests (or the sessions) carrying any of the badges picked. The picker groups the badges
  by family, offers only those the listed kind can carry, and says under each what it means and
  what to do about it.
- A session row shows the attention badges its model turns carried — a guardrail finding, a
  blocked tool, a tool loop, an unpriced model… — up to three and a count of the rest; clicking
  one lists the sessions carrying it; a badge picked in the filter shows on every row it matched.
- **Sort** orders the lists by a figure, largest first: the Sessions list by turns, cost or tokens
  (beside newest, oldest and alerts, now offered in the page too), the Audit list by latency on
  any one kind and by cost or tokens on LLM requests. Cost is compared as recorded, whatever its
  currency. A search keeps its newest-first order.
- The console's Audit list filters by API key.

### Changed

- Every dropdown in the console and the portal — the filter bars, forms and header pickers — now
  opens a list drawn in the console's theme instead of the browser's own, and works the same by
  mouse and keyboard. Suggestion lists (currency codes, embedding aliases, tool ids) and the date
  fields (a custom period, a key's custom expiry, an expert's restart date) follow it, with a
  themed calendar. Known limit: while a list is open, a screen reader does not yet announce
  the option the arrow keys move to; the choice is announced once made.

## [2026.11.91]

### Fixed

- Under the Windows sandbox, Open Code Review (and any tool written in Go that resolves its working
  folder) no longer fails with "Access is denied" in a project under your profile or a private root:
  the sandbox account may now list the folders on the way down to the project (your profile or the
  private root included) — names, sizes and dates, never what a file holds. Watching one of them, an
  agent can learn the names of files changed below it while it runs; the Portal Guide says so.

## [2026.11.90]

### Changed

- **BREAKING** for API scripts: an audit record's `transform_diff` no longer carries `effective_messages`, the
  request's whole message list after a transform changed it. What a transform changed stays in its
  steps and injection blocks.

### Fixed

- A session whose turns a transform, a tool rule or a sanitising step changed no longer stores each such
  turn's whole history again, so its view in the console and the portal grows with the conversation,
  not with turns × history.
- With more than one admin-api replica, the agent no longer analyzes a tenant again unasked right after
  another replica's cycle: a tenant runs at most once per its interval unless a run is triggered.
- **Experts → Run now** runs the analysis of your own organisation only; it no longer started every
  organisation's on the platform, whatever their interval and run window.

## [2026.11.89]

### Changed

- **BREAKING** for disaster recovery: a secrets export now carries the top-level line `export: true`, and
  only a file with it makes a rebuilt install wait for its data (provisioning held back; on the VM
  appliance and Docker, no backup until a restore). An export taken with an earlier release lacks it: to
  rebuild from one with this release or a later one, add the line to the decrypted file — without it the
  installer refuses a file holding values only an export carries (the provisioned accounts, the local CA) and
  makes any other a plain install. Export the secrets again once you run this release, so the file you keep
  carries the line. An earlier release refuses the line and needs none.
- **BREAKING** for monitoring scripts: on the VM appliance, `ssai-stow health` answers not ready until the
  boot is over and the health gate has judged it, saying so instead of running its check, so a script
  that waits for ready can then upgrade, back up or restore without being refused.

### Fixed

- On the VM appliance, a boot or health-gate step that was skipped or stopped no longer leaves upgrades,
  rollbacks and service operations refused for good, and `status` keeps an install failure recorded
  before such a boot.

## [2026.11.88]

### Added

- **Backups kept on the host and pulled over SSH** (VM appliance and Docker). Instead of a destination,
  `ssai-stow backup config --keep-local N` keeps the latest N backups on the host itself, encrypted as
  always to your public keys, for a tool reaching it over SSH to pull into its own store: `backup export`
  streams one out as a single archive, `backup run --output` takes one now and streams it out (no
  settings needed), and `restore --input` gives one back. No storage credential then lives on the host.
  The console's **Appliance → Backup** tab shows that the backups are kept on the appliance and how many.
- **`ssai-stow secrets rotate INTERNAL_SERVICE_SECRET`** replaces the secret the console and the admin
  API share in one pass (VM appliance and Docker), restarting the two services with the new value.
- **A VM upgrade takes the settings a new release adds**: `ssai-stow upgrade --set KEY=VALUE` (or
  `--answers`), as the Docker install already did — from this release on, so a VM upgrades to this
  release before one that adds a required setting.

### Changed

- **BREAKING** for scripts: an install rebuilt from a secrets export (`--secrets`) takes **no backup** — neither the schedule's nor
  an upgrade's — until a restore loads its data or it is provisioned afresh, so an empty machine never
  lands beside the lost one's backups; `status` says it awaits its data, and `backup run` is refused
  meanwhile.
- The installer, the VM's host daemon and the signature verifier no longer carry an unmaintained OpenPGP
  library.

## [2026.11.87]

### Added

- **Agent loop guard.** When a coding agent keeps making the same tool call and getting the same result,
  the gateway now notices it in the request's history and shows a **Tool loop** badge on the request,
  naming the tools and how many times the cycle repeated (cycles of up to five steps, such as edit →
  build → same error, are recognised). By default it only records (**Observe**). An organisation can
  choose **Nudge**, which adds a short note to the last tool result asking the model to change approach,
  or **Stop**, which also refuses tool calls for that one reply so the model answers in text with what
  it tried and what it needs. The organisation's choice is under **Settings → Budget**; each workspace
  can keep it or set its own on its **Limits**. A poll whose answer changes is never acted on (one
  whose answer stays the same counts as a repeat), a client that requires a tool call gets the note
  instead of a stop, and the Agent workspace is never guarded.

### Fixed

- **An LLM server's QoS tab shows what was just saved.** After **Save QoS settings**, the form went back
  to the previous values until the page was left and opened again, so a second save wrote those
  previous values back. The tab now shows the settings as stored as soon as the save answers.

## [2026.11.86]

### Fixed

- **Windows sandbox: OpenCode finds your shared skills.** OpenCode looked for `.agents\skills` in the
  sandbox account's profile, where there are none, so the skills kept in yours were missing from a
  sandboxed run. `ssai run` now names your shared skills folder to OpenCode 2 — launched, or offered to
  another agent as a tool — adding to the skill folders its own configuration lists; a run that sets
  `OPENCODE_CONFIG_CONTENT` itself keeps its value and is told the folder was not added. Codex also
  looks only in the sandbox account's profile and has no setting to point it elsewhere: keep the skills
  it needs in `%USERPROFILE%\.codex\skills`.

## [2026.11.85]

### Added

- **Web search can use Staan, a European web search API.** Under MCP Gateway → Web, pick **Staan** as the
  search backend and paste its API key: it is stored encrypted, never shown again, and only ever sent to
  Staan's own API. Staan cannot be selected without a key; choosing another backend removes it, and
  selecting Staan again asks for it. Optionally pick the market results are ranked for — France, Germany,
  the United States, the United Kingdom and other English-speaking markets — otherwise the market a model's
  language hint names, otherwise Staan's default (France). Each search returns up to 10 results and is
  recorded in the audit trail like a SearXNG one; whether a key is stored shows on the settings' audit
  row, the key never.

### Removed

- **BREAKING (admin API): the web settings no longer carry `engine_id`, and the search backends and fetch
  providers that could never be selected are gone.** `backend` is `searxng` or `staan`, `fetch_provider` is
  `builtin`; Brave, Tavily, Google Custom Search and Serper — shown as "coming soon" in the Web tab and
  always refused — are no longer listed, and an `engine_id` sent is ignored.

## [2026.11.84]

### Added

- **The container sandbox runs a dev container that uses docker compose.** A `devcontainer.json` naming
  `dockerComposeFile` and `service` was refused; `ssai run --sandbox docker` now runs it. The `service` is
  the sandbox: the agent runs in it, in the `workspaceFolder`. The other services (a database, a cache, a
  queue) run in a Docker engine inside the sandbox, started before the lifecycle commands and waited for
  until they run or are healthy; their data is kept between runs. The agent reaches each by its name, or
  at `localhost` with the dev container templates' `network_mode: service:db`; a service reaches the
  agent's container by the name of `service`. Several compose files are read as compose reads them. Of
  `service`'s settings, the sandbox applies the image or build, the user, the variables and the project's
  own folder; variables are filled from the project's `.env` and their defaults, never from your
  environment; `~/.ssh`, `~/.gitconfig`, `~/.aws` and the Docker socket are not mounted, and `run` names
  each setting it leaves out. Any other folder of your machine, and the settings that would widen what the
  container reaches (`devices`, `secrets`, `extends`, …), are refused by name. The sandbox installs its own
  compose CLI, so an image whose distribution ships an old one works too.

### Changed

- **The container sandbox reads its dev container files from the project only.** A `devcontainer.json`
  (or the folder holding it) that is a symbolic link to a place outside the project was read; it is now
  refused, naming where it leads, as are compose files, a `.env` and an `env_file` that do: what they hold
  reaches the container, and a link must not hand it a file of your home.

## [2026.11.83]

### Added

- **`ssai sandbox status` covers the native sandbox on every system.** It first says whether the native
  sandbox is ready on this computer and what it keeps between runs. On Windows that is the projects the
  sandbox account was granted: the grants stay between runs, so the account can write every project it
  ran in until they are revoked, and `status` now names each (with `-v`, every other path whose access
  its grant changed: the folders above it, the tool's, the holds on its git folder), and what a revoke
  left behind when it took a project's own folder back but not every other path. On Linux, macOS and
  FreeBSD the native sandbox keeps nothing. On Linux the container sandbox's images and volumes follow,
  as before; without podman installed, `status` says so instead of failing. It changes no access and no
  file.

## [2026.11.82]

### Fixed

- **Windows sandbox: the agent's commits carry your git identity.** They were authored by the sandbox
  account (`ssai-sbx-…` at the computer's name), or refused for want of one. `ssai run --sandbox native`
  now gives the agent the `user.name` and `user.email` your global git configuration gives you in the
  project as its own global configuration, so a repository that sets its own identity keeps it, as on
  your computer. That configuration is read-only to the agent: its `git config --global` fails, and
  what the sandbox account's own global configuration held no longer applies. Aider, with an identity
  in your global git configuration, no longer needs one set in the project, or `--no-git`.

## [2026.11.81]

### Added

- **`ssai sandbox doctor` (Windows) says why the agent cannot open a file, and `--fix` repairs it.**
  It checks the sandbox account on this computer and, in the project of the current folder (a named
  one, or every granted one with `--all`), that the project is granted, that a project outside your
  profile sits in a folder private to you, the folders and files that inherit nothing (copied in
  with an access list of their own, or locked by a tool), and the files moved into the project after
  the grant, which keep the access of the folder they came from. It changes nothing unless `--fix`,
  which lists what it will do and asks (`--yes` to skip the question): it turns inheritance back on
  for those items, keeping their own entries but those of every account, and applies the project's
  access again to everything below. It never changes the own access lists of the `.streamscopeai`
  folder or of the configuration files `ssai` provisioned. It exits 1 when it finds a problem. `ssai run` names what
  its first grant of a project does not reach, and points to it.
- **A long sandbox grant, check or repair on Windows shows its progress**: a line counts the files as
  it goes (a plain line every few seconds when the output is not a terminal), then says how many it
  covered.

### Changed

- **BREAKING (Windows CLI): a project outside your profile now sits in a folder private to you, made
  once for every project in it.** `ssai run` makes the folder directly under the drive's root (`C:\Projects`
  for `C:\Projects\team\app`) — meant to hold only your project data — private to you as a whole, as your
  profile is, after asking: it stops inheriting from
  the drive and no longer lets every account read or write it (nor gives whoever creates a file there
  full control of it, nor keeps an entry of its own giving every account access on an item in it), and the folders and files in it that inherited nothing inherit again. Before,
  only the project folder was made private, and every account could still read it. A program kept in
  that folder is reachable by the agent only where a run grants it (the tool's own folder, `ssai`'s);
  install shared tools for all users instead. A folder that
  already names none of those is private as it is. `--private-project` is renamed `--private-root`.
  Under a private root, the agent can no longer change who may open the files it creates. A project
  folder an earlier `ssai` made private keeps running as it did, with that warning; `ssai sandbox
  doctor` reports it and `--fix` makes its folder private the new way. A project inside your profile
  that every account may write, by its own access list or one it inherits, is made private the same
  way, after asking; so is the project folder itself where you may not change the folder above it
  (one an administrator made).
- **The Overview dashboard's attention tiles follow the period you pick.** Alerts, Blocked tools,
  Guardrail, Errors and Upstream health's refusals counted the last 24 hours whatever the period said;
  they now count the selected period like every other panel, are labelled with it, and their links
  open the list on exactly the rows they counted. **BREAKING (API):** `GET
  /api/v1/admin/analytics/cross/attention` takes the window as `days` or `start`/`end`, like the
  other dashboard reads (default one day), in place of `window_days`, and returns the window it used
  as `start`/`end`.

### Fixed

- **`ssai sandbox revoke` with no folder refused a project whose tools were provisioned globally**
  ("not inside a provisioned project"); it now takes back the project `ssai run` confines to in the
  current folder, and a project folder deleted since its grant can still be named.
- **A dashboard period of more days than a date can hold made the request fail** with a server error;
  `days` above a century is now refused as an invalid window.

## [2026.11.80]

### Changed

- **The VM appliance runs on Kairos 4.6.** A running appliance upgrades onto it as usual, and rolls
  back to the previous release whole. The system no longer merges extension images found on its
  disk over `/usr` or `/etc`: what runs is the signed OS the release carries.

### Fixed

- **An appliance with a second network interface answered IPv6 clients unreliably**: from the boot's
  first seconds that interface kept IPv6 routes of the primary's network, so a reply could leave by
  it and never arrive. The appliance's network is now only what its settings give it, from the start
  of the boot, so an appliance with IPv6 off has no IPv6 address at all: if you reach one over an
  address its router advertised, turn IPv6 on (Operator Guide, *Changing the network settings*)
  before upgrading.
- **A crafted URL could crash the service reading its origin** (RUSTSEC-2026-0592: a stack overflow on
  nested `blob:` URLs, such as one an upstream sends in a redirect); the URL library is updated.

## [2026.11.79]

### Added

- **`ssai run` confines the agent on FreeBSD.** Each run puts the tool in a jail of its own, built by
  a service set up once per machine with `sudo ssai sandbox setup` (`--check` checks it, `sudo ssai
  sandbox uninstall` removes it) and removed when the run ends or `ssai` is killed. Inside, the tool
  runs as you and sees the system read-only, a `/tmp` of its own, and of your home only the project,
  its own folders and the read-only tools the other platforms grant; its only network route is the
  gateway, through the run's guard; git's hooks and configuration and `.streamscopeai/` are
  read-only and `.git` cannot be renamed; it gets a terminal of its own. A tool published for Linux
  only runs there under the Linux binary compatibility (FreeBSD 15.0 or newer). `--sandbox off` is
  no longer needed on FreeBSD, and a workspace that requires the sandbox now accepts FreeBSD runs.

## [2026.11.78]

### Fixed

- **`install.sh` fetched from the gateway's API address now installs.** Its check of whether the
  machine trusts the gateway's certificate asked a path only the console's address answers, and
  read any error answer as an untrusted certificate, so a script fetched from the API address — or
  one answered by the pre-login rate limit — reported a trusted certificate as untrusted and stopped
  with "publishes no root CA". Only a failed connection or TLS handshake now counts. The install command the
  portal shows was affected only by the rate limit.

## [2026.11.77]

### Added

- **The `ssai` CLI for FreeBSD.** Every gateway now serves an amd64 build for FreeBSD 14.4 and newer:
  `install.sh` installs it (and, for a gateway with a private CA, adds its root to the system trust
  store through `certctl`), and `ssai update` keeps it current. Logging in, provisioning and `sync`
  work as on any system; FreeBSD has no sandbox, so `ssai run` there needs
  `--sandbox off`, and is refused where the administrator requires the sandbox.

## [2026.11.76]

### Fixed

- **A model's answer cut short is closed as truncated for a client of another protocol.** When the
  upstream closed the connection mid-answer (a server hitting its context limit), an OpenAI Chat
  Completions client of a translated model was sent no finish and no end, and a Gemini client a half-written tool call with
  empty arguments. Both now get the answer closed as truncated (`finish_reason: "length"`,
  `finishReason: MAX_TOKENS`), and a Gemini client is never sent a tool call whose arguments were
  cut off — whether the connection closed or the model hit its own token limit — it is told in its
  place, and the request's record names it as not delivered. A client of a translated model whose
  upstream closed before any of the answer is told to retry (`overloaded_error`), as an Anthropic
  client already was. The request is recorded as truncated where the model's server cut the answer.
- **An upstream error after a finished answer no longer costs the client the answer.** A model
  server that reported an error after its answer had finished made every client's SDK raise and
  discard the answer. The client now receives the whole answer and the stream's normal end; the
  request's record still shows the upstream's error. An error after an answer that itself ended in
  failure still reaches the client.
- **A model server that sends Anthropic or OpenAI Responses stream events without their event names**
  is now read correctly instead of yielding an empty answer.
- **Gemini's `CONTINUATION` finish (its token limit) reaches a client of another protocol as a
  truncated answer, and `ESCALATION` as a filtered one,** instead of an error.
- **A prompt a Gemini model blocks reaches a client of another protocol as a filtered answer** (for
  example `finish_reason: "content_filter"`) instead of an empty stream.
- **A tool of an MCP server whose name starts with `mcp-` is read as that server's** when a client
  writes it in the plain `<server>_<tool>` form (OpenCode), instead of as a tool of no server, so the
  server's tool rules apply to it.
- **`ssai run --sandbox learn` reaches the gateway alone.** A learn run leaves the filesystem open to
  record what a client needs, and is meant to keep its network to the gateway; it was given the
  workspace's full destination policy, so on a workspace allowing the Internet it reached every
  destination not blocked. Its network is now the gateway alone, as its banner says; a learn run no
  longer reads the workspace's destination lists (an entry this build cannot read no longer refuses
  it), and `--network policy` cannot widen it.

## [2026.11.75]

### Added

- **The Windows `ssai` CLI a gateway serves is signed by Norvex Labs** (Authenticode, SHA-256,
  timestamped). An organisation that deploys the published certificate (thumbprint
  `8061BA54146A8D17F22E4B5210650147C1CAB75A`) to Trusted Root and Trusted Publishers sees the
  signature as valid and can allow the CLI by publisher in App Control (WDAC) or AppLocker. Without
  it, SmartScreen and Smart App Control treat the CLI as before.

### Fixed

- **A stream that fails no longer hands the client a tool call it cannot run.** When the model's
  stream failed before its answer finished — an upstream error, or the stream idle timeout — a client
  whose protocol was translated to OpenAI Chat Completions or Gemini was still sent the tool calls
  still being assembled, a Gemini call with its arguments cut off as `{}`. It is now sent only the
  error, as Anthropic and Responses clients already were, and the request's record names each call
  that was not delivered.
- **An upstream's error reaches every client in that client's terms.** An Anthropic client of
  another vendor's model is now told when an error is a timeout, an overload, a rate limit or a
  rejected request (`timeout_error`, `overloaded_error`, `rate_limit_error`,
  `invalid_request_error`) instead of always `api_error`. An OpenAI-compatible server's error sent
  as a bare message, or without the members a client requires, now reaches an OpenAI Chat Completions
  or Gemini client of the same protocol as that protocol's error object (OpenCode refused it), and an
  OpenAI Chat Completions client whose upstream ended on its own error is sent the `[DONE]` that ends
  the stream.

## [2026.11.74]

### Fixed

- **A model that stops sending mid-answer now ends the client's stream with an error the client
  understands.** When the upstream went silent past the stream idle timeout (5 minutes by default),
  a client speaking the upstream's own protocol was sent an error in no protocol's format (OpenCode
  aborted the session on it), and one whose protocol was translated was sent nothing. Every client now
  gets a timeout error in its own protocol's format, after the text it was already sent: an Anthropic
  `timeout_error` event, the OpenAI error chunk followed by `[DONE]`, a Responses `error` event, or a
  Gemini `DEADLINE_EXCEEDED` error. An Anthropic client of a translated model gets this error instead
  of a `max_tokens` stop. A stall after the answer finished is not an error: the client gets the
  stream's end (`[DONE]`, `message_stop`), and once its usage had arrived the request is no longer
  recorded as timed out. A Gemini client of a translated model is now told when an upstream error is
  a timeout, an overload, a rate limit or a rejected request, instead of always a server error. A Chat error that arrived with usage the client had
  not asked for is no longer dropped.
- **A tool rule written for one MCP server no longer applies to a client's own tool whose name starts
  with that server's name in another case** (for example a tool `W_A` beside a server `w`).

## [2026.11.73]

### Fixed

- **A conversation whose client sends its session id on its MCP and A2A calls too is listed once.**
  Since 2026.11.62 those calls were also listed as a second, empty session beside the conversation.
  The Sessions list no longer lists that session beside its conversation, unless it carries an
  expert alert you are shown, and the conversation's page links to it (**All tool and agent calls under
  this client's session id**). A search, an **Alert** filter or a **Linked** choice still lists it
  flat. Nothing is removed. A conversation from before the upgrade folds it once it continues. A
  client that only calls MCP or A2A tools still has a session of its own, whose page now names its
  user, key and workspace instead of "--".

## [2026.11.72]

### Fixed

- **A tool-call rule written for the built-in Web server now decides the web searches and fetches
  the gateway runs for a substitution rule.** A rule on the built-in Web server's `web_search` or
  `web_fetch` — with no server filter, or one matching that server (`*` included) — now refuses or
  rewrites the same call when the model reaches it through a substituted tool (a provider's
  server-side search, or a coding client's own web tool), beside the rules on the client's tool
  name, which are read first.

## [2026.11.71]

### Added

- **Sub-agents nest under their parent in the Sessions list**, in the console and the portal. The
  list shows top-level sessions; a parent's sub-agent badge opens its sub-agents in place (up to 25,
  then a link to the session), and the parent shows when one of its sub-agents carries an expert
  alert. A continuation stays a row of its own. A search, an alert filter or a **Linked** choice
  shows the flat list, where a sub-agent's row names its parent. A sub-agent whose parent is not on the list (no longer
  kept, excluded by your filters, or one a portal member cannot see) stays a row of its own.
  The API lists sessions flat unless asked for `linked=top_level`.
- **Show expert alerts** — a Portal & clients profile's Portal pages setting. Each session's
  alerts reach its user in the portal as its own workspace's profile decides.

### Changed

- **BREAKING (portal) — members now see their sessions' expert alerts by default**: the alert and
  its note, the alert badge on a request, a sub-agent's alert on its parent, and the alert filter.
  Turn **Show expert alerts** off in a workspace's Portal & clients profile to keep them
  console-only, as before. The portal sessions API now applies `alert_level` and `sort=alerts`
  (to the alerts the member is shown) instead of ignoring them, and refuses `sort=alerts` with a
  search term, as the console's does.
- Deep pages of the Sessions list load faster.

## [2026.11.70]

### Changed

- **BREAKING (audit) — a gateway whose audit trail cannot keep up now holds new requests rather
  than dropping their records.** `AUDIT_FAIL_MODE` defaults to `closed`: a gateway producing audit
  records faster than it can store them on its own disk serves at the rate it stores them, the
  Inline AI analysis endpoint included, rather than dropping them. Set `open` (**Settings →
  Advanced**, applied when each gateway restarts) to keep serving at full speed and drop those
  records instead. An unreachable or upgrading console holds no request in either mode: the gateway
  keeps buffering its records on its own disk, up to its outbox cap.
- The limit meters in the portal and the console no longer carry a "fleet estimate" note.

## [2026.11.69]

### Changed

- **BREAKING (tool rules) — a tool rule filtered on an MCP server applies to the model's calls to
  that server's tools.** Before, a rule with an MCP server filter acted only on the MCP gateway:
  when a model called the tool through the LLM gateway the rule never blocked, rewrote or classified
  anything there, although the console's risk classification showed it matching. It now applies to
  the tool's definition, the model's call (streamed or not) and the tool's result — for a tool the
  client runs or the gateway serves, not a provider's own MCP connector. The server is a gateway
  virtual server's upstream, or, for a server the developer runs themselves (a local MCP server),
  the `<server>` of a tool the client names `mcp__<server>__<tool>` (Claude Code, Codex, Qwen Code);
  `-` and `_` match each other, as Codex writes a server's `-` as `_`. A rule you wrote with a
  server filter may therefore start acting on model traffic it ignored before. The rule sandbox now
  tests the server filter too.

## [2026.11.68]

### Changed

- **BREAKING (audit) — what a gateway does when its audit trail cannot keep up is a setting,
  `AUDIT_FAIL_MODE`.**
  Before, a gateway serving faster than it could store its audit records slowed down and grew in
  memory until it was restarted.
  - **`open` (the new default)** keeps serving and drops the records it cannot queue. Each is
    counted in `streamscope_proxy_audit_dropped_records_total`, with an error logged at most once a
    minute; a dropped request leaves no audit row.
  - **`closed`** holds each new request until the audit trail has room, so no request's record is
    lost and the gateway slows down instead.

  An unreachable console does not by itself trigger either: the gateway keeps buffering on its own
  disk. What fills the queue is a gateway producing records faster than it can store them. The
  records queued in memory per kind fall from 10,000 to 1,000 (`AUDIT_CHANNEL_CAPACITY`).

### Fixed

- **A gateway under a burst of long agent sessions no longer runs out of memory recording them.**
  Each turn of a conversation re-sends its whole history and tool list. The gateway recorded all of
  it on every turn, and held it until the audit trail had taken it in. A few hundred agents working
  without pause on long sessions could exhaust a 2 GB gateway in seconds. Three changes fix this:
  - A turn now records only the messages and tool list the audit trail does not already hold, and
    names the others. Requests carrying images, documents or audio still record their whole history.
  - An MCP call's arguments and answer are held as text while they wait to be recorded.
  - Requests no longer pile up in memory waiting, with their records, for room in the audit trail
    (see `AUDIT_FAIL_MODE` above).

  New gauges show the content the gateway knows the audit trail holds, and how often a turn's
  messages are found there.

- **One organisation can no longer crowd others out of the MCP gateway's session records.** Each
  organisation holds at most half of each record the gateway keeps of MCP client sessions, upstream
  protocol eras, client log levels and the upstream connections it opens itself. Those connections
  are now limited by the memory they take, not their number: an upstream server answering its
  handshake with large instructions takes the room of several, and one answering with more than
  64 KB is used for its request but not kept.
- **Windows sandbox: no error dialog when security software blocks the Task Scheduler.** On a
  computer whose security software stops the sandbox account from using the Task Scheduler, a run
  no longer shows an error dialog before and after it. The tasks it could not check are reported as
  a warning.
- **Windows sandbox: shared skills are readable.** Skills installed for several clients, kept once
  in `.agents\skills`, are readable by the sandboxed client.

## [2026.11.67]

### Changed

- **BREAKING (field profiles) — tool rules recognise a gateway MCP server's tools under every
  client's naming.** Each coding client shows a virtual server's tools to its model under a name of
  its own — `mcp__web__web_fetch` in Claude Code and Codex, `mcp_web_web_fetch` in Gemini CLI and
  Crush, `web_web_fetch` in OpenCode. Tool rules and field profiles now read each of these as the
  tool of the MCP upstream server behind the virtual server, the server the MCP gateway itself
  names, on the request, on the answer (streamed or not), in tool-result redaction and in the
  console's risk classification, tool inventory, field discovery and rule sandbox. Before, a call to
  the built-in Web tools missed their own field profile under every client and was caught only by a
  generic one, and OpenCode's and Gemini CLI's calls to any virtual server's tools were not
  recognised at all. A field profile scoped to an MCP server now matches by the upstream server's
  name: one keyed on a virtual server's slug instead stops matching a model's calls — rename it to
  the upstream's name. A client's own tool whose name only starts like a slug (OpenCode's
  `web_search` beside the `web` virtual server) stays the client's. A Web substitute rule rewrites
  only the client's own web tool, never a virtual server's tool, which the gateway already serves.

### Fixed

- **Codex's MCP tools reach every model.** Codex declares each MCP server's tools as a Responses
  `namespace` group. On a route to a Chat Completions, Anthropic or Gemini model the gateway dropped
  the whole group, so the model saw none of the tools; it now offers each tool to the model as
  `<namespace>__<tool>` (`mcp__web__web_fetch`) and hands the model's calls back to Codex as the
  member of its namespace, streamed or not. A Responses model is sent the group as Codex declared
  it. Tool rules and field profiles read these calls as the MCP server's tools on every route. A
  request whose namespace member would reach the model under the same name as another of its tools
  is refused with a 400.

## [2026.11.66]

### Changed

- **BREAKING (MCP) — a `completion/complete` whose `ref` names a prompt or resource the virtual
  server does not serve answers `-32602` (Invalid params)**, in every protocol revision, as the MCP
  completion specification answers an invalid prompt name. It was `-32001` for a prompt no route
  serves (and for an unknown resource on an older revision); a prompt a route filters out already
  answered `-32602`, and the two now answer alike. A resource ref names its `uri` in the error's
  `data`.
- **The installer moves to a newer Stowage.** The VM is no longer created by the installer:
  `vm create` writes the disk and the seed and prints the steps, and an OpenTofu root of your own
  creates the VM from `vm seed --json`; `vm destroy` and `vm create --create opentofu` are gone. A
  VM created that way by an earlier installer keeps running and upgrading; remove it with that
  installer's `vm destroy`, or adopt it into a root of your own. On TrueNAS, `vm truenas
  import-image`, `seed` and `stop` are documented.
- **The first start after the upgrade recreates every service once** (each container is now told
  the deploy shape it runs on). On the VM appliance the console's memory tile then shows the whole
  VM's memory.
- **A restore loads only this install's own backups** unless `--unrecorded` is given (a backup
  another VM took — a rebuild's, a restore drill's source).
- **VM disk images are published weekly** (and on request), not with every release; a release
  without disks boots the newest disk set of its channel and writes its own OS at first boot.

### Added

- **New installer options:** `--registry-login-file` and `registry-login` (a pull login per
  install), `--acme-ca` / `--acme-ca-root` (another ACME CA than Let's Encrypt), `--known-hosts-line`
  for the VM's SSH host key, `upgrade --dry-run` / `rollback --dry-run` on the VM, and on Kubernetes
  `k8s secrets export` / `k8s install --secrets` (disaster recovery across shapes).
- **The gateway's metrics show what it holds per user and per session**: the turns it keeps to
  recognise a conversation's next turn, the budget and rate counters it tracks, its MCP sessions,
  the upstream connections and notification streams behind them, and how many audit records the
  console has answered for — so a gateway's memory can be sized from what it serves before it runs
  short (Operator Guide § Monitoring — Prometheus metrics).
- **The Server Tool Substituted badge names the client's settings the gateway did not apply.**
  When the gateway runs a provider's server-side web search itself, the limits the client set on
  that tool (`max_uses`, a domain list, `user_location`, a code-execution caller, …) are listed on
  the request's badge by name only, never their values.

### Fixed

- **The audit trail keeps up with a few hundred active users.** The console merged each gateway's
  budget and rate counters one at a time; with a few hundred users that took several seconds per
  report and the gateway's audit records queued behind it without end. Counters now merge in
  batches.
- **The images carry OpenSSL's latest security fixes** (OpenSSL 3.5.9-r1 in every image the
  release ships but the database's, whose official image has no such build yet), and the console's
  Node.js its latest patch release.
- **The guardrail's record of what it already screened is held to its size in real memory.** It
  counted only part of what each entry costs, so it could grow to about three times its limit.
- **MCP — a modern client asked for input it did not declare is told what it is missing.** The
  `-32021` the gateway answers in that case now carries `data.requiredCapabilities`, listing every
  capability missing, not only the first; an upstream asking for an input kind the gateway does
  not know is answered as the upstream's failure instead.
- **Past a few thousand MCP users, the gateway no longer forgets a live MCP session or opens a new
  upstream connection on every call.** Each MCP session store holds up to 65,536 entries (was
  4,096, `MCP_SESSION_MAX_ENTRIES`), and the upstream connections the gateway opens itself, larger
  each, up to a quarter of that; a session already held is always kept current at the limit,
  where before its activity stopped being recorded and it could be dropped while in use. A new
  entry past the limit is counted in a metric and logged once per sweep rather than on every
  request. The upstream session behind a client session the gateway no longer holds is now
  released once idle, where before it was kept for the gateway's lifetime.

## [2026.11.65]

### Changed

- **BREAKING — requests per minute are limited per surface.** The workspace pool, the default
  member limit and member exceptions now each take three request rates: LLM (chat, media and
  analysis), MCP (the built-in Web tools included) and A2A. Before, one rate counted all three
  together. On upgrade every rate you had set is copied to all three surfaces, so no surface you
  capped becomes unlimited — but the three together can now reach up to three times the old
  figure; lower a surface's own field to tighten it. A refused request's 429 (and an MCP call's
  error data) names the `surface` beside the `bucket`. A script that writes a workspace's or a
  member's limits must send the new fields: a field left out of a full update is cleared, as for
  the existing ones.
- **BREAKING (MCP) — an unknown tool or prompt answers `-32602` (Invalid params)**, including a
  name a route filters out and a built-in Web tool the server does not offer (`web_search` with no
  search backend), in every protocol revision, as the MCP specification's own example does; it was
  `-32004`.
- **BREAKING (MCP) — a tool call a tool-call rule blocks now answers as a tool error** (a result with
  `isError`) naming the rule, so the model can adapt, instead of the JSON-RPC error `-32506`; the
  audit records it as blocked, as before. A blocked resource read or prompt still answers `-32506`.
- **New workspaces start with a default member limit** of 120 LLM, 300 MCP and 60 A2A requests a
  minute, so one member's runaway client cannot use up the team's pool. Existing workspaces keep
  what they have; the Agent and Inline AI workspaces take no default.
- **A workspace's default member limit no longer applies to service accounts**, in every
  workspace: a service account is held by the workspace pool, the organisation ceiling and its own
  member exception, if you give it one.
- **A new budget counts the spend already made in its window.** Setting a member, key or
  organisation budget where there was none now counts the spend the audit trail already holds for
  the current day and 30-day period, so a $50 monthly limit set after $40 of spend stops at $50
  instead of letting $90 through.
- **BREAKING — the built-in Web tools speak the interface models know.** A failed `web_search` or
  `web_fetch` call on the Web MCP server now comes back as a tool error the model can read and act
  on (a result with `isError`: a short code such as `invalid_tool_input` or `url_not_allowed`, then
  what to fix), instead of a JSON-RPC error (`-32505`, `-32506`, `-32500`, …) many clients never show
  the model. `web_fetch` reads a long page in slices: `max_length` (characters, at least 1) and
  `start_index` replace `max_bytes`, which is no longer read — a call still sending it gets the whole
  page — and a cut page says where to continue. The tools carry clearer descriptions, a title and read-only hints, and `web_search`
  returns structured results. A substitution rule's fetch tool gains the same optional paging
  arguments; a rule you edited keeps working as it is.

### Fixed

- A web search the gateway runs in place of Anthropic's own now reports a failure with one of the
  error codes Anthropic defines, instead of an internal one a strict client could not read.
- An MCP server's tool that reports a failure (`isError`), and a streamed JSON-RPC error, now
  show as errors on the request's audit entry (a tool's own failure under its own category), with
  the message bounded and stripped of credentials; both read as successes before.
- A web call with malformed arguments is audited as invalid arguments rather than as a
  configuration error.
- A web search the gateway runs for a Responses client names its query in `action.queries` as well
  as `action.query`, as the current specification defines both.
- In the CLI, a run's end always releases its hold on the sandbox's run lock, so a cleanup that
  needs the lock alone is no longer skipped when another process was starting at that instant.

## [2026.11.64]

### Added

- **Open Code Review works as a tool of another sandboxed client.** An agent run under `ssai run
  --sandbox` (OpenCode, Claude Code, …) can now run Open Code Review, for example as a skill, with
  the Open Code Review setup provisioned for the same workspace. Before, it failed with "no valid
  LLM endpoint configured". A new client-profile setting, **usable as a tool**, decides which
  clients this applies to: it is on for Open Code Review only, and turning it on lets the agents
  of the workspace's other clients read that client's key. It applies to clients provisioned
  globally; run `ssai sync` to pick it up.

### Fixed

- After a client run in a terminal under the Windows sandbox, copy and paste work again in that
  terminal: the terminal modes the client left on (mouse tracking, bracketed paste and the like)
  are switched off when the run ends.
- Leaving a client run under the Windows sandbox is faster: the cleanup of what the sandbox
  account left scheduled no longer starts PowerShell, so it takes a fraction of a second at the
  start and the end of each run instead of several seconds, and the files the agent wrote are
  handed back in parallel.

## [2026.11.63]

### Changed

- **BREAKING (API):** The conversation API no longer returns `detected_spawn_points`; a subagent's
  spawning call is named by its session link (`link.spawned_at`).

### Fixed

- Gemini CLI's built-in subagents use the model the client was set up with, instead of a Google
  model the gateway does not serve (which made them retry without pause for up to ten minutes).
  Provision Gemini CLI again to get the new settings.
- A session is titled by the user's own prompt, not by the context a client puts before or after
  it: Gemini CLI's session context, Crush's todo reminder, Qwen Code's memory catalog, Goose's
  turn context.

## [2026.11.62]

- **Each conversation an agent runs is its own session, and sessions are linked by what they
  quote.** A session is now one conversation, decided by its messages: a client that sends one
  session id for several conversations side by side (OpenCode names its parent's session from
  every subagent) gets one session per conversation, so session counts rise and each reads as the
  agent ran it; a client that keeps only the latest part of a long conversation stays one
  session, and a client's instructions or environment sent as the first message never make two
  conversations one. A new conversation is linked to a recent one of the same user when its
  opening quotes it: a subagent opening with the prompt its parent's tool call gave it moments
  before is the parent's **child**, placed at that call; a conversation opening with the summary of
  an earlier answer (a compaction) **continues** it. A single line two conversations share links
  nothing, nor does a client's `X-Parent-Session-Id` header, and the instructions and reminders a
  client adds to every conversation are never read as a quote. Links are found for conversations
  up to a day apart, from the upgrade on. The MCP, web and A2A calls made under a session id still
  show in the conversations that carry it, while each was under way, and so does a media call (an
  image, an embedding, speech) made under the session id; a Responses turn chained to an earlier
  answer joins the conversation its session id is having. A session row
  counts its sub-agents, and a compacted conversation links forward to the one that continues it.
  **BREAKING (API):** on a session summary and a session's conversation, `parent_session_id`, the
  `linkage_*` fields and `child_count` are replaced by `link` (the session it is linked to, the
  kind of link, what it was read from, and a sub-agent's spawn point) and `links` (its sub-agents
  and the session that continues it).

## [2026.11.61]

- **The gateway's session tracking holds long agent sessions in a fraction of the memory, and its
  ceiling is set in megabytes.** The turns of one conversation now share the messages they have in
  common instead of each repeating every earlier one, so a gateway remembers far more sessions in
  the same memory, and turns are numbered in the order they arrive. The ceiling is a memory size,
  `SESSION_DETECTOR_MAX_MB` (by default a tenth of the gateway's memory limit), replacing the entry
  count `SESSION_DETECTOR_MAX_ENTRIES`, which is no longer read. The record saved for restarts is
  written in a new form: at the upgrade, a conversation in progress that names no session of its
  own continues as a new session, and one that does (`X-Session-Id`) numbers its next turns from 0
  again.

## [2026.11.60]

- **The gateway's session tracking uses less memory.** The record of recent turns the gateway links
  sessions with keeps each message's hash as 32 bytes rather than as text, about a third of the memory
  per hash; long coding-agent sessions, whose every turn repeats the earlier messages' hashes, gain
  the most.

## [2026.11.59]

- **Security: the console's web framework is updated** (SvelteKit 3.1.1), fixing two high-severity
  advisories (GHSA-3r8g-jcqq-3p5j, GHSA-m9j8-jcmv-hp69) that 2026.11.58 was published with.
- **`npx` and `uvx` work under the native sandbox whatever the client.** A local MCP server started
  with `uvx` under OpenCode (or with `npx` under a client not written in Node, such as Codex) failed
  on its package cache, as did an agent's own `uv run` or `npx`. Every client may now write npm's and
  uv's caches and uv's tools folder — created on a first run when npm or uv is installed — and run
  the Python versions uv installed, on Linux and macOS. uv's logins stay out of every client but the
  Python-based ones.
- **The container sandbox trusts the certificate authorities your machine trusts.** A client under
  `ssai run --sandbox docker` could not reach a gateway whose certificate your machine's system store
  already trusts (a corporate CA): the container knew only its image's public roots. Node in the
  container now also trusts your machine's system store when neither the run nor the image names a
  certificate file of its own, and the client's installation into the image trusts it too. A
  container run that waits for `ssai sandbox prepare` now names the command for the client being run
  (`ssai sandbox prepare claude`) instead of a placeholder.

## [2026.11.58]

- **A gateway serving several hundred active users no longer stops answering.** Once enough users
  were active within a week, the gateway could stop accepting requests entirely — health checks
  hung, nothing was logged and the process used no CPU — until it was restarted. A remote MCP server
  on the older SSE transport answering a request long after the gateway gave up on it could do the
  same.
- **Memory limits sized for more users.** The console's limit rises from 256 MB to 384 MB (it used
  159 MB at 500 active users), and on Kubernetes the gateway and admin API pods' from 512 MiB to 1 GiB,
  with a 512 MiB request. The Operator Guide now says what was measured: 500 active users within a
  4 GB VM's memory, and what large coding-agent turns and long sessions cost while in flight.

## [2026.11.57]

- **The tool dashboards and the audit list stay within the admin API's memory on a busy
  deployment.** The tool inventory (the dashboard, and the agent's tool review every cycle), each
  tool rule's activity on the Tool rules page, the tool-call feed and tool field discovery read the
  whole window's tool calls, or every tool list it named, at once — a client sending large file
  writes or a changing tool list could restart the admin API at its memory limit. The inventory and
  rule activity now read the window's tool calls one at a time, and the feed and field discovery
  read tool lists a few at a time. The merged request list ("All" kinds, console and portal) no
  longer holds the full content of every row up to the page it shows, nor does the tool-call feed
  for its MCP and web calls.

## [2026.11.56]

- **A long agent session opens without exhausting the admin API's memory.** Opening a session of a
  few hundred turns or more could grow the admin API by gigabytes until its memory limit restarted
  it — notably an OpenCode session whose subagents ran side by side, which share the root session
  and so make nearly every turn a fresh start. A session now shows each message once: a turn that
  starts afresh shows only what the session has not shown yet, and each system prompt shows once. A turn's tools load when its Request
  Parameters panel is opened, in the console and the portal alike, rather than one tool list per
  turn. **BREAKING** for API clients: a session's `turn_params[].params` no longer holds `tools`;
  each entry names its tool list by `tools_hash` with its `protocol`, and
  `GET …/audit/tool-definitions/{hash}?protocol=<protocol>` returns its `tools`.
- **A Gemini turn lists every tool it offered.** The Request Parameters panel and the tool-call
  feed showed only the first function of each Gemini tool group and none of its built-in tools
  (Google Search, code execution, …); they now list them all.

## [2026.11.55]

- **A model's refusal reaches every client.** A Chat model's refusal now reaches a Responses client as a
  refusal part and an Anthropic or Gemini client as text, where it was left out; a Responses refusal
  reaches a Chat client in the message's `refusal`, streamed or not, where it was folded into the
  content. A refusal a round the gateway runs a tool in carries on to the model's next round. A
  response script no longer rewrites a streamed Responses refusal (it never rewrote any other), and the
  response PII guardrail scans a refusal on its own, as it masks it.
- **Reasoning effort and prompt-cache options follow the serving model.** A reasoning effort of `xhigh`
  or `max` now reaches a model documented to take it as asked — on OpenAI's API, `xhigh` on GPT-5.2,
  5.2-Codex, 5.3-Codex, 5.4, 5.4 mini, 5.5 and 5.5 pro, and both on GPT-5.6, 5.6 Sol and GPT-6 Sol, Luna
  and Astra; on Claude, `xhigh` on Opus 4.7 and later, Sonnet 5 and later, Haiku 5.5 and the numbered
  Fable and Mythos models, `max` on those and on Opus 4.6, Sonnet 4.6 and Mythos Preview — and a model
  taking fewer levels gets the deepest one it does, which the audit row names; a request the gateway
  re-sends in the client's own protocol keeps its level. A thinking budget the gateway sizes from
  `xhigh` or `max` is larger than the one for `high`. `prompt_cache_options` now crosses between Chat
  Completions and Responses to OpenAI's GPT-5.6, 5.6 Sol and GPT-6 Sol, Luna and Astra. Both apply on
  OpenAI's own API; an Azure deployment is sent `high` and no cache options, as before. The effort
  `none` now also reaches GPT-5.4 and GPT-5.4 mini.
- **An image's detail crosses between Chat Completions and Responses** (`image_url.detail`,
  `input_image.detail`, `original` included), is named where Anthropic or Gemini cannot take it, and
  shows in sessions as a file's does.
- **Sessions record what the client was sent.** A streamed answer whose text a response script rewrote
  no longer records the sources the client was not sent with it. A Chat stream carrying annotations,
  which some servers send though the streaming format defines none, is no longer stored in the response
  cache, where its replay lost them, and a client of another protocol is told they were not carried. A client's
  request to compact the conversation shows as requested, apart from a compaction that happened.

## [2026.11.54]

- **An OpenAI client is answered as the Chat Completions and Responses APIs define it.** A streaming
  Chat client that did not ask for usage (`stream_options.include_usage`) is no longer sent the extra
  usage chunk, whose empty `choices` broke clients reading the first choice of every chunk; one that
  asked still gets it. The rest of a client's `stream_options` (`include_obfuscation`) now reaches the
  upstream. A negative `seed` is accepted. `temperature`, `top_p` and the penalties reach the upstream
  exactly as written on every path, never as `0.699999988`. An upstream's output limit now also caps
  `max_completion_tokens`, not only the older `max_tokens`. A Responses request that names no
  `model` or no `input` — one relying on a stored prompt or conversation — is refused with an error
  saying why, instead of a parse error.
- **Newer request settings are carried or named on a translation.** A reasoning effort of `xhigh` or
  `max` is sent to another protocol as `high`, which every reasoning model accepts, and the audit row
  now says so. A file's `detail` reaches a Responses upstream and is named where it is lost. The newest
  Responses input items (`program`, `program_output`, `compaction_trigger`) are recognised and named on
  a translation rather than read as unknown. A Responses refusal now reaches a client of another
  protocol as text instead of an empty answer.
- **Sessions and the audit show what an OpenAI answer cites, and when the model refused.** An answer's
  annotations — a Responses answer's web pages and files, streamed or not, a Chat answer's web pages —
  are recorded and shown in the **Sources** list, as are those of an answer sent back in a
  conversation's history; a response PII guardrail reads and masks their titles, a response script that
  rewrites the text drops the annotations pointing into it, and such an answer is not stored in the
  response cache. An answer that is the model's refusal is recorded with the refusal as its text (a Chat
  refusal was recorded as an empty answer) and badged **Refusal**; it is not stored in the response cache,
  and a response PII guardrail now masks it. In a conversation's history, a program the model ran and its
  output show as a tool call and its result, a compaction request as a compaction, and a file the
  detail it was sent with.
- The database image takes the current rebuild of the official PostgreSQL 18.7 Alpine 3.24 image, with
  its latest OS package updates.

## [2026.11.53]

- **An Anthropic request reaches Anthropic with every block member the Messages API defines.** Forwarded
  to an Anthropic upstream, a request lost a text block's `citations` (in a message, a tool result or
  the system prompt), a tool call's `caller` and `toolset_name`, and a tool result document's `title`,
  `context` and `citations` settings — so a conversation's web-search and document citations, and a
  programmatic tool call's link to the code that made it, were gone on the next turn. They now travel
  as sent. A translated request names each one it cannot carry on the audit row. The inbound guardrail
  screens a tool result document's name and context like a message's. Any rewrite of a text — by the
  guardrail, a script or a tool-policy redaction — drops that text's citations. A document name sent
  to Anthropic is kept within the 500 characters it accepts, and an empty one is left out, instead of
  failing the request. A notice the gateway adds to the system prompt goes beside the client's own
  blocks, which keep their cache breakpoints.
- **Sessions and the audit show what an answer cites.** A message that cites sources — an Anthropic
  answer's web-search or document citations, streamed or not, or such an answer sent back in a
  conversation's history — carries a collapsed **Sources** list with each source's title or link, where
  the quote is, and the quote; a document shows the context sent beside it. A response PII guardrail
  now reads each quoted source too, and masks it in an answer that is not streamed; a response script
  that rewrites an answer's text drops the citations quoting it. Such an answer is not stored in the response
  cache. A request translated for another
  protocol names the citations its client was not sent.

## [2026.11.52]

- **Git works in a submodule under the Windows sandbox.** A commit or any other git command inside a
  submodule's folder failed with "dubious ownership"; with Git for Windows 2.46 or later, every
  repository in the project is now trusted for the run.
- **`ssai restore` keeps a gateway key out of git.** A restored file holding a gateway key the CLI
  recorded is checked like a provisioned one: refused when git tracks it, kept out of commits when it is untracked. Refusing a
  tracked file your clone marks `skip-worktree` or `assume-unchanged` now says so — git does not promise
  that either mark keeps a change out of a commit.

## [2026.11.51]

- **On macOS, a sandboxed tool can write to `/dev/null`.** Under `ssai run`, every write to `/dev/null`,
  `/dev/zero`, `/dev/tty`, `/dev/stdout`, `/dev/stderr` or `/dev/fd/<n>` was refused, so `git commit`
  failed and every `2>/dev/null` in an agent's shell command failed the command instead of hiding its
  errors. Those devices are now writable; nothing else under `/dev` is.
- **`ssai provision` and `ssai status` read every OpenCode 2 setting that takes it off the gateway.**
  They now name an agent a Markdown file pins to another provider, a config loaded after the gateway's
  that sets the default `model` elsewhere (every agent without a model of its own runs there — a
  repository's root `opencode.json` does this under `ssai run`), and a deny in OpenCode's top-level
  `policies`. A project config kept in a folder other than `.opencode` is judged the way `ssai run`
  launches it, and `status` run from a shell inside that project's `ssai run` judges plain `opencode`
  from your own config folder. `ssai run opencode` now prints the same warnings as it starts, judged from the folder
  you start it in — so a config there that a global provisioning's `status` cannot see is named too.
  Under `--sandbox docker`, whose home your machine does not read, the run checks the OpenCode configs it
  loads inside the container, with the agent's own permissions.
- **A global OpenCode provisioning lifts a deny of every provider in OpenCode's top-level `policies`.**
  Its provider rules — the gateway's allow and the deny of OpenCode's own hosted provider — now go in
  that list as well as in `experimental.policies`, so a `deny` on `*` there no longer hides the gateway
  from plain `opencode`.

## [2026.11.50]

- **An MCP notification subscription answers for each server on its own.** When a client opens a
  `subscriptions/listen` stream, the gateway's acknowledgement answers for each route separately, so two
  routes to one server no longer vouch for each other's resources, and once a server's own stream has
  acknowledged what it agreed to deliver, later subscriptions leave out what it declined. A server's own acknowledgement no longer reaches other
  subscribers as a stray notification.
- **The CLI keeps your keys and sign-in tokens out of every git commit.** When your home directory is a
  git repository, `ssai login`, `provision` and `sync` add the CLI's own settings folder and each tool
  config they write your key into to that repository's `.git/info/exclude` (read by your clone alone)
  and say so; any command refreshing your sign-in does the same. They refuse — before signing in or
  asking for a key — when git already tracks one of those files, when a rule in that repository's
  `.gitignore` brings them back, or when a git repository is above it but git cannot answer for it (git
  not installed, a broken repository). A `--dry-run` or `--print` in a project now keeps its
  `.streamscopeai` folder git-ignored too.

## [2026.11.49]

- **A Responses client's prompt-cache breakpoints reach an Anthropic model.** A `prompt_cache_breakpoint`
  on a message part or a tool result's part is sent to an Anthropic upstream as a cache breakpoint at
  the same place, of Anthropic's default lifetime, the latest four of them; earlier ones and a lifetime
  the client stated are named on the request's translation badge. A cache breakpoint a target has no place for — any breakpoint sent
  to Chat Completions, Gemini or Responses from another protocol — is now named there too, instead of
  being left out silently. Moving a breakpoint from one turn to the next no longer splits a Responses
  session.
- **A Gemini prompt written beside an image in the same part reaches the model.** The text is sent as a
  part of its own, read by inbound screening and shown in the audit like any prompt.
- **A Gemini client's text sent with a tool's result reaches another protocol's model.** Text in the
  same turn as a function response is now sent after the result, where it came before it and an
  Anthropic or Chat Completions model refused the request.
- **A Responses turn that failed or was cancelled no longer hands its tool calls to a client of
  another protocol.** A Chat Completions, Anthropic or Gemini client receiving such a turn,
  non-streamed, gets its text and a notice in place of the calls, with a stop that claims no tool call,
  and the audit row records each call as not carried.

## [2026.11.48]

- **Inbound screening reads a Gemini conversation's tool results.** A code execution result's output and a
  built-in tool's response that a client sends back in its history are now screened like the results of
  other tools the server ran. An enforce edit replaces only that text: the code, the call and what pairs
  the result with it stay as sent.

## [2026.11.47]

- **The portal explains how the sandbox works.** Under the Quickstart's run step, a short expandable
  reference lists the run modes (the default sandbox, `--sandbox docker`, `--sandbox off`), what a run
  can reach and what to do when something is blocked, the commands that keep a container up to date,
  and the other options. The step's own line no longer says every run uses the native sandbox.
- **`ssai sandbox status` lists only projects that still exist.** A project whose folder was deleted is
  no longer listed; the images and volumes the sandbox made for it show under "Not used by a project".

## [2026.11.46]

- **The experts read text written in a framework's tag form.** A block shaped like context a client
  injects (`<system-reminder>`, a slash-command echo) is shown to the experts in a section of its own,
  each distinct block once per session, so instructions written in that form no longer go unread by
  them, in a share of what they read set aside for it.
- **A request script's message edits keep everything the script does not see.** Each message a script
  is given now carries `origin`, the message of the request it is, and is written back over that
  message: an edit keeps the message's images, its `name`, thinking blocks, the calls' signatures and
  every item around it as sent. A script that drops, adds, moves or copies messages keeps every turn
  whose messages it kept together, edited in place; a turn it split or partly dropped is rebuilt from
  what it wrote, shown as **Not applied** on the request where that lost something the script cannot
  see. A map the script builds itself is a new message. The seeded compression script now keeps the
  last user message's images. On the OpenAI Responses API, an edit is now applied, and reasoning and
  shell items are kept. On Gemini, a call the client sent without an id is never written back with one.

## [2026.11.45]

- **A default container image per Portal & clients profile.** With **Allow the container sandbox** on,
  the profile's Sandbox section sets the image `ssai run --sandbox docker` uses in a project that has no
  `.streamscopeai/sandbox.json` of its own, with its Docker engine switch and its memory and CPU limits.
  A project's own file still replaces it whole; without either, the run is refused as before. The
  sandbox adds the tool to the image itself, as for any image.
- **The container sandbox's disk use is visible and freed per project.** `ssai sandbox status` lists
  each project's image, tool layers and volumes with their sizes, what no project uses any more, and
  what a prune would free; `ssai sandbox prune --project` removes one project's — the registry image
  the sandbox pulled for it included — and `ssai sandbox prune` everything the sandbox made. An image
  you had before, or named yourself, is never removed.
- **Editing a lifecycle command no longer rebuilds a dev container image with features.** The Dev
  Container CLI now builds it from what the build reads (the image or Dockerfile, the features, their
  order and lockfile, the users), so a changed `postStartCommand`, `postCreateCommand` or variable runs at
  the next run with no `ssai sandbox prepare`, and `initializeCommand` beside features is noted instead of
  refused.

## [2026.11.44]

- **The container sandbox's Docker engine just works.** With `"docker": true`, plain `docker run`,
  `docker build`, compose, Testcontainers and kind reach what the sandbox allows, with no proxy
  setting: every connection made in the container, the engine's own containers and builds
  included, is taken to the sandbox's guard by name, and what it refuses is named after the run.
  An image without Docker Engine (such as `mcr.microsoft.com/devcontainers/javascript-node:22`) gets
  one from its own distribution instead of failing to start `dockerd`.
- **The container sandbox no longer needs Node.js in the image**: the tools it installs run on a
  pinned Node.js runtime of the sandbox's own, verified against its published checksum, which
  leaves the image's own `node` to the project.
- **The sandbox's network has three settings**, on a Portal & clients profile's Sandbox section:
  **Internet** (every destination a blocked list does not name), **Allowed lists only** (what an
  allowed list names, as before) and **Gateway only**. A new organization's Default, and a profile
  created fresh, start on **Internet** with a new seeded **Internal networks** list blocked — the
  private, shared, loopback and link-local address ranges stay out of reach; existing profiles
  keep **Allowed lists only**.
  A developer can narrow a run to the gateway alone with `ssai run --network gateway` (for the
  container sandbox also `"network": "gateway"` in the project's `sandbox.json`), and the run's
  banner names the setting.
- The database image moves to PostgreSQL 18.7 (the official Alpine 3.24 build; CloudNativePG's 18.7 image on
  Kubernetes), carrying the zlib, Kerberos and libxslt security fixes.
- **Fixed: on PostgreSQL 18.7, configuration changes could take seconds to reach the gateways** — an external
  database that had moved to 18.7 matched each model to its catalog entry by reading the organization's whole
  model catalog, once per route. The request log also finds each request's session directly now, instead of
  comparing against every session of the organization.

## [2026.11.43]

- **Fixed: a session's system prompt could be shown cut short**, in the console and the portal:
  a prompt that mentions a framework tag in its own text — Claude Code's describes its
  `<system-reminder>` blocks — ended at that mention, and the session's analysis read the same
  shortened prompt. The system prompt is now shown, and analysed, exactly as sent. Elsewhere a
  framework block is only a tag that begins a line, through its closing tag, so a message that
  mentions such a tag is shown as written. A request's detail view now shows these block cards
  too, and their names are translated in the portal. A user message starting `[SYSTEM` or
  `[SUGGESTION MODE` is shown as the message it is. A conversation in progress across the upgrade
  may continue as a new session when its messages mention such a tag, start with an unclosed one,
  or carry one inside a line.
- **BREAKING: a session conversation's `framework_reminder` event names its block with a code**
  (`system_reminder`, `deferred_tools`, `local_command`, `command`, `session_context`) instead of
  a display name ("System Reminder", …), on the console, portal and request-detail APIs.
- **Fixed: inbound PII screening missed what a user wrote after mentioning a framework tag**
  ("why does `<system-reminder>` show up? …"); the rest of the message is screened again.

## [2026.11.42]

- **BREAKING: a workspace's OIDC auto-membership pattern matches a whole group name.** `IT` now
  joins members of `IT` alone, no longer of `IT-Admins` or `SECURITY`: write `IT.*` for "starts
  with" or `.*IT.*` for "contains". A pattern anchored on one side only now matches whole too
  (`^eng-` matches `eng-` alone: write `eng-.*`), and a provider that sends several groups as one
  string no longer matches part of it. Memberships already granted are kept. A stored pattern
  that begins with an embedded option such as `(?i)` now joins nobody: rewrite it (`[Rr][Dd]` for
  `(?i)rd`). Saving a rule refuses a pattern that is not a valid regular expression, a blank
  value, and a claim name without a pattern or the reverse (a rule is cleared with `null`); the
  workspace page lists example patterns.
- **Fixed: one broken workspace OIDC rule stopped every workspace's auto-membership**, and so did
  a U+0000 anywhere in the ID token: the whole sync failed at each sign-in, silently. Each rule
  is now judged alone, on its own claim's values.

## [2026.11.41]

- **Fixed: a gateway could lose audit records while one very long agent session flooded it.** A
  session of thousands of turns made the gateway's local buffer of audit records — what it holds
  until the control plane has them — lock up for over an hour: records of every organisation on
  that gateway were lost, and the buffer grew far past its size cap. A write to the buffer now
  waits its turn instead of failing, none waits behind a whole batch or a long read, and sending
  costs only what is sent, so the buffer drains and its size cap holds.

## [2026.11.40]

- **Open Code Review is a supported client.** `ssai provision` detects `ocr` and writes its
  configuration for the gateway (OpenAI-compatible by default, Anthropic Messages and Responses
  variants, MCP servers included), as does the portal Quickstart; its traffic is named Open Code
  Review in the audit, its MCP calls included; `ssai run` runs it in the sandbox on Linux, macOS and
  Windows. On an organisation that existed before this release it arrives **disabled**, flagged
  **new**, on each Portal & clients profile: enable it where it should be offered.
- **Fixed: on Windows, most clients started under the sandbox without their configuration.**
  Qwen Code, OpenCode, Crush, the Continue CLI, Mistral Vibe, Aider and Open Code Review read the
  configuration `provision` wrote into your profile only from their home folder, which under the
  sandbox is the sandbox account's — so they started unconfigured (OpenCode fell back to its own
  hosted model). Each is now pointed at its folder in your profile, which alone is granted. A
  Python tool installed with uv or pipx (Aider, Vibe) now starts under the sandbox. Known limits on
  Windows, in the Admin Guide: Aider needs a git identity set in the project, Mistral Vibe stops at
  its first session, and Open Code Review's `review` needs a project outside your profile.
  On Linux, Mistral Vibe now gets a Python tool's grants under the sandbox (uv's and pipx's
  folders), where it was given a Node tool's.

- **Fixed: some MCP calls were recorded with no client application.** A modern MCP client's
  discovery and notification-stream requests, which the gateway answers itself, and requests the
  gateway refused before forwarding, and the sampling an upstream asked of a call, carried no app
  in the audit even when the client named itself with `X-App-Id`. They now carry the app the
  request names, as its forwarded calls do.

## [2026.11.39]

- **Fixed (security): a conversation could show another user's message.** When two users of an
  organisation sent the same prompt, the stored copy of the first sender's message could be shown in
  the second sender's conversation — including the context their client adds to it (a coding
  agent's reminder carrying the user's email, project instructions and git status), or their
  `name`. Each distinct message is now stored on its own, so a conversation shows only messages its
  own requests sent. **Conversations recorded before this release can still show another user's
  copy**: which copy each one shows cannot be told after the fact. They leave with your retention
  period; to remove them sooner, delete the affected sessions or use **Wipe All Data**.
- **Fixed (security): a response cache hit could carry another caller's identifiers.** On an OpenAI
  Responses provider, an answer served from the cache repeated the `metadata`, `user`,
  `safety_identifier` and prompt cache key of the request that first produced it. A cache hit now
  carries the requester's own.

## [2026.11.38]

- **Fixed: the gateway offered no `ssai` for macOS since 2026.11.36.** Those releases were
  published without it; every release now carries the macOS build of its own version, and is not
  published without it.
- **`ssai-stow updates` on Docker and Kubernetes** (`k8s updates`): which release `upgrade
  --version` would move to, with its changelog, read from the install's registry and signed by a
  key the install trusts — as on the VM appliance.
- **Fixed: on Windows, a sandboxed run's first start went over every file in your profile.**
  Opening the folders above the project to the sandbox's account rewrote the access of everything
  under them, so on a full profile the first run of each project or tool, and each revoke, took
  minutes. Those folders are now changed alone; only the project and the tool's own folders are
  given access file by file, once.
- **BREAKING (Windows): a project folder every account may write is made private instead of run
  as it is.** `--allow-outside-profile` is gone. When the project folder lets every account on the
  computer write it (a folder made directly on a drive does), `ssai run --sandbox` explains why the
  sandbox cannot confine its writes there and asks to make it private to you; `--private-project`
  does so without asking. A folder above the project that every account may write is named on
  each run. A project on a network share, which the sandbox's account cannot reach, is refused. A project
  outside your profile that no other account may write now runs without any flag.

## [2026.11.37]

- **`ssai provision` says when your CLI is older than the gateway's.** Every run first checks the
  version the gateway serves and, when it is newer, names the `ssai update` to run — so a provision
  an older CLI can no longer complete still tells you the fix. `ssai sync` does the same once a day,
  now before it syncs rather than after.
- **Fixed: on Windows and macOS, `ssai login` named the device `unknown-device`.** It now names
  it after the machine.

## [2026.11.36]

- **The portal's CLI steps name no particular client.** The Quickstart's run step reads
  `ssai run <client>` and says what to put there: the client's id as `ssai status` lists it, or
  the command that starts it.

## [2026.11.35]

- **A more confined installation, on every shape.** The front that terminates TLS runs as an
  unprivileged user; provisioning, the schema check and the backup runner run with a read-only
  root and only the capabilities they need; on the VM appliance the firewall also drops traffic
  forwarded between its own interfaces, IPv6 as IPv4. The front's web server, the backup tool and
  the release scanner are updated. An existing install is moved over at its upgrade, nothing to do.
- **The installer says more about itself.** `ssai-stow --version` prints the release it carries;
  `ssai-stow describe` lists what that release offers without an install; `ssai-stow status --json`
  also lists every setting the install records.

## [2026.11.34]

- **Hide conversations or the Requests page for a team.** A Portal & clients profile gains a **Portal pages**
  tab with two switches. **Hide conversations** removes the Sessions page and all conversation content from the
  member's portal — a request's details, media and tool definitions; the Requests page, if still shown, then
  lists each request with its time, model, tokens, cost and status only, without a content search, and a
  request does not open. **Hide the Requests page** removes that list. What is hidden is withheld by the
  gateway, for scripts and automation keys too, not only left out of the page; a page a member has open gives
  way at its next refresh and comes back the same way. Each switch applies to a member only when every
  workspace they belong to has it on; a member of no workspace follows the Default. Usage figures and limits
  stay visible; with conversations hidden, Home no longer lists recent sessions.

## [2026.11.33]

- **Local MCP servers.** An MCP server that runs on the developer's own machine can now be managed like the
  others: store its command line on the MCP Gateway page's new **Local servers** tab — typed by hand, or
  prefilled from a catalog entry's package (npm and PyPI packages derive their `npx` / `uvx` command; any other
  package opens the form with the reason the command is yours to type) — grant it to workspaces, and the portal
  Quickstart and `ssai provision --local-mcp <slug>` write it into the member's client configuration (Claude
  Code in a project, Claude Desktop, Cursor, Cline, Codex, Continue, Crush, Gemini CLI, Goose, Mistral Vibe,
  OpenCode, Qwen Code; a client that cannot take one says the server was left out). A secret never goes through
  the gateway: an environment variable holds a plain value or is left for each developer to paste, and a
  variable marked secret holds no value for as long as it exists. A setup that gets only local servers needs no
  gateway key. `ssai provision` shows each whole command line before writing; `ssai sync` shows one that
  changed, and removes — whole, pasted values included — a server that was turned off, revoked or deleted;
  nothing else in the file is touched and the tool stays managed. A server's slug is fixed once it is created. The
  gateway does not see a local server's own traffic; tool rules still apply to the model's calls to its tools.
- **BREAKING** (API): a catalog document may declare packages and no remote (one with neither is refused);
  the adopt action's result carries `local_server_id`, and its `upstream_id` / `virtual_server_id` are empty for
  a package; a Quickstart or provision warning names its server by `virtual_server_id` or `local_server_id`.
  **BREAKING** (CLI): the CLI's record of what it provisioned changed shape — after updating, run `ssai
  provision` once in each place you provisioned before.
- **Changed:** `ssai provision` run again on a tool keeps the MCP servers it already has. With no MCP flag a
  tool's gateway MCP servers used to be dropped under `--yes` (and re-proposed otherwise); they are now kept,
  like its local ones, while still offered to the workspace. `--mcp` / `--all-mcp` replace the gateway servers,
  `--local-mcp` the local ones, the new `--no-local-mcp` takes the local ones out, and `--no-mcp` selects none
  of either kind. A tool also stays on the setup it was provisioned with unless `--template` names another. A
  first provision is unchanged. A tool set up for MCP servers only with none selected is left as it is, with a
  line saying so, and one tool refused by the gateway no longer stops the others from being written.

## [2026.11.32]

- **Portal & clients profiles per workspace.** **Governance → Client access** is now **Portal & clients**, a
  list of profiles: the Default, and the ones you create for a team — each an independent copy that a later
  change to the Default does not reach. Assign one on the workspace's **Access** tab and that workspace's
  members get its clients in the portal Quickstart and `ssai provision`, and its sandbox rules (required
  sandbox, container sandbox, destination lists) in `ssai run`; a member of several workspaces gets each
  workspace's own. Deleting a profile sends its workspaces back to the Default; **Set as default** promotes a
  profile as it stands, and developers follow it at their next provision, sync or run. A workspace is never
  without a profile, and the Agent and Inline AI workspaces stay on the Default. A profile's Clients tab has
  **Offer all** and **Offer none**.
- The portal Quickstart wizard works in the workspace selected in the header: it lists that workspace's
  clients and starts over when you switch. A configuration already on screen stays — its key is shown only
  once — under a notice naming both workspaces, until you start over. A workspace offered no client says so,
  and a failed load can be retried. The wizard and `ssai provision` offer only the providers and MCP servers
  the chosen workspace grants, not those of your other workspaces
  (`GET /api/v1/portal/mcp/virtual-servers` takes an optional `workspace_id`).
- **BREAKING:** reading the Quickstart's clients now names the workspace: `GET /api/v1/portal/quickstart/clients`
  and `GET /api/v1/portal/quickstart/clients/{id}` take a required `workspace_id` for a signed-in member (400
  without it, 403 for a workspace you are not a member of); an automation key answers for the workspace it is
  bound to, and one aimed at another workspace is refused with `workspace_membership_required` — on these
  reads and now also on the Quickstart render and the provision bundle, which answered
  `workspace_manager_required`. Update `ssai` (`ssai update`): an earlier `ssai provision` is refused. The Quickstart marks a
  client compatible from the selected workspace's grants alone. The error code `profile_kind_default_only` is
  gone; a profile choice a kind does not take answers `profile_choice_unsupported`.

## [2026.11.31]

- The portal Home's To do line for an MCP server waiting on you reads **Connect**, whether the server needs a
  sign-in or your own values; the API keys page no longer repeats it with its own banner.

## [2026.11.30]

- **Portal Home is your dashboard.** Today's and the last 7 days' spend and requests with a spend-per-day strip,
  your recent sessions, and beside them a **To do** card that appears only when something waits for you: an MCP
  server that needs your sign-in or values, an API key about to expire, a first key to create, and each machine
  whose `ssai` is out of date (named by its host, with the `ssai update` to run). **My limits** shows only the
  limits that are set, and nothing when none is. The start actions are a row of buttons in the header.
- **BREAKING:** the portal **Usage** page is removed: its figures are on Home, its limits under **My limits**, and
  the usage of each key (requests, tokens, spend, last used, for today or the last 7 or 30 days) on **API keys**.
  The portal Home API no longer returns `limit_warnings`; it returns the daily figures, the limits that apply and
  the out-of-date CLI hosts instead.
- `ssai` names its version, operating system and host on each call to the gateway, so the portal can tell you
  which machine to update.
- The portal **Quickstart** opens on **Set up via CLI**; the web wizard is the second tab. A banner above both
  names the MCP servers waiting for your sign-in or values.
- A missing MCP value or sign-in now says who acts and where. The console's **Test** result tells the
  administrator whether each user enters a value in **Portal → Sign-ins**, the client sends it, or the
  administrator must set it (with a button to the server's settings), and each server's card lists every header
  with who fills it and flags a required administrator value that is not set. **Portal → Sign-ins** shows each
  server's state and one button for the next step. An agent calling a server that waits for the user's value or
  sign-in is answered with the address of the portal's sign-ins page.
- The console records a notification (**MCP server cannot be called**) for an enabled MCP server every call to
  which fails — a required administrator value missing or unreadable, or an incomplete OAuth client — linking to
  the server.
- The console's **Test** button calls an MCP server with the administrator's values and lists its tools, prompts
  and resources, or names the values it waits for — a user's, the client's, or a user's sign-in.
- An MCP server keeps the values its address was finished with: the editor shows them, and changing one keeps
  the others. A catalog entry shows which servers were adopted from it, and the link survives a catalog reset.
- Quickstart and `ssai provision` say which MCP servers they left out of a tool's configuration, and why.
- Binding an upstream that reads the client's own `Authorization` to an endpoint that signs its clients in with
  OAuth is refused: such a client could never reach it.
- The portal **Sign-ins** form is prefilled with the values you entered before, except secret ones.
- A pasted `server.json` keeps the `_meta` of other vendors, in the catalog and on the adopted server.
- An MCP server's short secret (under 8 characters) is hidden in error messages only where it stands as a whole
  word, so it no longer blanks every matching letter.
- The Continue CLI runs under the native sandbox on Linux; a Node.js tool needs Node.js 22.21 or newer there.

## [2026.11.29]

- **BREAKING:** MCP servers are described the way the MCP Registry describes them, and their credentials are the
  headers they declare. A catalog entry is a `server.json` document: paste one to add your own, or view any
  entry as one. An upstream server declares the headers it expects — a value on its own, or a template such as
  `Bearer {token}` — and each value is filled by the administrator (locked, never shown to users), by each user
  in **Portal → Sign-ins** (stored encrypted per user), or by the user's MCP client on every call (never
  stored). This sets up servers such as a Jira and Confluence server that takes personal access tokens in its
  own headers: the administrator locks the addresses, each user enters their own tokens. OAuth sign-in combines
  with declared headers on one server. Adopting a catalog entry asks who fills each value, and the values of
  any variables in its address.
- **BREAKING:** the upstream modes `no_auth`, `service_account` and `byot` are gone, with the `credential`
  field. A server with no headers needs no credential; a shared bearer token is an administrator-filled
  `Authorization: Bearer {token}` header (offered as **Bearer token (shared)**); a token the client sends is a
  client-filled header. Such a header is forwarded to that server only; the client reaches it on `/mcp/<slug>`
  with its usual gateway key — except a client-sent `Authorization`, which uses `/fwd/<gateway key>/mcp/<slug>`
  (a pass-through `vk-` key reaches only an endpoint whose every server takes just that client token). Two
  servers attached to one endpoint cannot expect the same client header. The MCP admin and portal API shapes
  change accordingly.
- **BREAKING:** this release resets every organisation's MCP configuration: the catalog (it is restored from
  the shipped list, so entries you removed reappear and your own entries are gone), every upstream server,
  endpoint and route, the workspace grants of the endpoints removed, and every user's MCP sign-ins. The
  built-in Web endpoint is kept with its grants, but no longer routes to any server you attached to it. API keys,
  audit records and sessions are untouched. Rolling back across this release is refused: back up before
  upgrading, and restore that backup to go back. Until every gateway runs this release, one still on the
  previous release calls MCP servers without their declared headers.
- **Portal → Sign-ins** lists every server that needs your own account or values, and opens a form with just
  your fields; disconnecting also deletes the values you entered. **Try a server** reports a server that needs a
  value your client sends, and a server that answers with a redirect, instead of failing.
- The gateway no longer follows an MCP server's redirect to another address: a header it declares could reach a
  host nobody configured.
- Client configurations generated by the Quickstart and the CLI write every header each MCP server needs, with a
  placeholder for each value the client sends.
- The MCP catalog's built-in list is refreshed: 118 servers.

## [2026.11.28]

- The container sandbox runs a dev container's lifecycle commands and applies its environment. `onCreateCommand`,
  `updateContentCommand` and `postCreateCommand` run before each tool's first run in the project, and again when
  they, their environment or the image change; `postStartCommand` and `postAttachCommand` run before it on every run. They run as the
  tool's user in the project folder, one after another and each to its end, through the same sandbox as the tool;
  a command that fails stops the run before the tool starts. The commands of the features an image was built
  with run first, and the variables its dev container metadata sets apply, for an image named in `sandbox.json` too. `containerEnv` and `remoteEnv` apply to the commands and the tool (`${containerEnv:PATH}` reads the image's
  value); the sandbox's own variables, such as its proxy, still win.
- A dev container built from a Dockerfile is rebuilt only when what it is built from changes (the Dockerfile, and
  the `build` keys of `devcontainer.json`), no longer for an edit to another key such as a lifecycle command; one
  that uses `features` is still rebuilt for any edit.

## [2026.11.27]

- **BREAKING:** the container sandbox's `.streamscopeai/sandbox.json` holds named sandboxes:
  `{"sandboxes": {"default": {"image": "…"}}}`, with the keys of the earlier form inside a named entry.
  `ssai run --sandbox docker` starts the one named `default`; a file in the earlier form is refused naming the form to
  use, and one naming another sandbox, or one sandbox twice, is refused.

## [2026.11.26]

- The container sandbox (`ssai run --sandbox docker`) installs a tool where a rebuilt image's newer release always
  reaches it: `ssai sandbox prepare` now picks up the tool's latest release for an image whose npm installs under
  the user's home, which the sandbox keeps between runs and which used to hide every later install. The first
  run of each tool after the update installs it again; the earlier image stays until `ssai sandbox prune`,
  which also removes every agent home the container sandbox keeps.
- `ssai sandbox prepare` works for a project whose `sandbox.json` names an image built on this machine
  (`localhost/…`): it uses that image as it is, where it used to fail trying to pull it from a registry.
- A dev container that uses `features` is told that the Dev Container CLI building it pulls its `build.cacheFrom`
  from this machine's network, where it used to be told that cache is not used.

## [2026.11.25]

- Expert analysis reads a turn that reaches the console late. A gateway that could not deliver its records for a
  while delivers them with the time they happened; when that was further back than the session cooldown, analysis
  had already passed that time and never read the turn unless the session got more traffic. Analysis now reads
  sessions in the order their turns arrive. It starts over from the upgrade: a turn that arrived before it and was
  not yet analyzed is not read, and restarting a profile's analysis from a date reads the sessions active after
  that date that a turn has reached since the upgrade.

## [2026.11.24]

- **BREAKING** for an inline gateway that redirects traffic without naming the provider host: a request sent with
  the Inline AI key on the redirect path must now carry `X-Origin-Host`, and one without it is refused. A request
  naming no host used to go to the workspace's only pass-through, or the one pass-through speaking the request's
  API format, whichever provider had issued the client's key: a client's key for one provider could reach another.
  The model list on the redirect path follows the same rule.
- An analyzed request whose policy changes were not applied no longer shows them as sent. The conversation view
  showed a blocked tool removed (beside the **Would block** chip), an injected system prompt or rewritten messages,
  though the inline gateway forwarded the client's request as it was; the turn now records what the model was sent,
  and the steps still show what policy would have changed. A request the inline gateway refused records no change
  either.

## [2026.11.23]

- A server's automatic token-latency target is shown only once every gateway replica has learned its own. Each
  replica holds the limit to the target it learned itself, so while one was still learning, the QoS tab and the
  dashboard showed a target that replica did not apply, and its limit could grow past it. Until every replica has
  learned, both now say the target is still learning.

## [2026.11.22]

- **BREAKING** for an `ssai` older than this release, which cannot render the new Aider configs: `ssai update`
  first. Aider works with every model alias. Its config named a model whose alias holds a character YAML must
  quote (an Ollama tag such as `llama3.1:8b`, or the `<your-model-name>` a BYOK config leaves to fill in) as
  `openai/"llama3.1:8b"`, a model the gateway does not serve; it is now written as one value. Re-run `ssai
  provision` (or copy the Quickstart again) to rewrite an existing config. An Aider profile edited in the
  console keeps its own templates: reset it, or write its model values as `{{concat "openai/" model_alias}}`
  rather than `openai/{{model_alias}}`.
- Aider's config file is set up with `~/.aider.model.metadata.json` beside it, giving its model the gateway's
  output cap and, when known, context window, and naming its weak model: on a gateway provider it no longer warns
  of an unknown window, or tries to download a public model list, on every start — under the Linux and macOS
  sandbox (`ssai run --sandbox`), a download the egress guard refused and printed. The Quickstart's shell
  variant, which writes no file, now names the model too (`AIDER_MODEL`, `AIDER_WEAK_MODEL`). Under that sandbox
  Aider can also read its `~/.aider.model.settings.yml`.
- Aider traffic is recognised as Aider. Aider calls models through generic SDK User-Agents, so its requests were
  attributed to no app. The App Registry's Aider entry now matches the opening of Aider's system prompt in each of
  its edit modes, and of its commit-message and chat-summary calls. An Aider entry edited in the console keeps
  its own patterns: reset it to get these.

## [2026.11.21]

- Inline AI documentation: the Admin Guide now covers both ways an inline gateway hands over intercepted traffic.
  - **Redirect**, for a provider's own API: Streamscope calls the provider with the client's own key, and policy
    is applied in both directions.
  - **Analyze API**, for the AI web and desktop apps and any request the gateway does not redirect: answers are
    only observed.

  It also covers what an operator turns on to accept a redirect — the provider's pass-through, granted to the
  Inline AI workspace — and states that a redirected request naming its host reaches only the pass-through
  serving that host.

## [2026.11.20]

- The settings a Gemini message part carries beside its media — a video clip's interval, frame rate and processing
  mode, an image's or document's media resolution, a model turn's thought signature — reach a Gemini model as the
  client sent them. A request translated to another protocol names on its row the settings that protocol cannot
  carry. A Gemini system instruction's image or file reaches no other protocol, and a request translated to one
  now names it on its row. A system instruction's text marked `thought: false` is read as part of the system
  prompt — by a translation, the audit and a transform script — and a transform script that shortens a system
  prompt of several text parts to its first one now has its edit applied. A cached answer for a message's media is reused only for the same settings on the same part.
- The response cache matches a request on what the client sent: the conversation with every setting on every
  message and part — another provider's reasoning, a message's `name`, a text part's `cache_control`, an image's
  `detail` or `transformations`, a tool result's `toolset_name` — wherever it sits. Two requests the gateway read
  alike but the model would read differently were served one answer. The same conversation sent through two API
  formats is now cached separately, a question that shares its turn with a tool result is matched exactly, not by
  meaning, and a client's per-user bookkeeping (`safety_identifier`, `prompt_cache_key`) splits no shared cache.
  A Chat Completions text, image or audio part's settings beside its data now reach a Chat Completions upstream
  as the client wrote them, and a request translated to another protocol names them and a message's `name` on
  its row.
- When the gateway continues a conversation itself — answering a tool call it ran, or completing a call parked by an
  earlier request — a model on the client's own protocol receives the client's messages as an ordinary request of
  the client's would send them, followed by the gateway's turns, rather than rebuilt with what the gateway models
  of them. A Chat Completions system message in the middle of a conversation now stays where the client put it, as
  it does on every other request.
- The Tool Calls page lists each call of a turn on its own row with its own policy record when a Gemini model calls
  one tool twice without call ids, and every call policy removed is listed. A blocked or would-block banner lands on
  the call the policy read, even when its arguments were repaired first, and a Gemini call's id is recorded with its
  policy record. A call is shown with the result that names its id — calls repeating an id take its results in turn,
  and a call without an id or one policy removed shows none rather than another call's; the session view pairs them
  the same way. A link to one call from an earlier release opens its turn without expanding the call.
- A Gemini model's function call without an id — the Gemini API usually leaves it out — is given one by the gateway,
  whatever the client's protocol, streamed or not: the client returns it with the call's result, and the audit records
  the same id, so the session view and the Tool Calls page show each such call with its result. A Gemini model is
  still sent its calls back without the gateway's id. A tool-result rule's record of a Gemini function response that
  names no call is shown on that response, and its rule reads the arguments of the call it answers rather than of the
  last call of that name.

## [2026.11.19]

- The installer moves to a newer release of its deployment tool. The gateway, control plane, console and provisioning
  images move to Alpine 3.24.4, and their system zlib, as the front's and the backup runner's, is 1.4, past a critical
  decompression flaw (the console's node runtime carries a zlib of its own, built without the module the flaw is in).
  The database image, the official PostgreSQL build pinned by digest, still carries zlib 1.3.2.
- `vm create` now takes a `byo` certificate and the secret inputs (in the answers file), sending them over SSH to the
  first install, so a VM can start in `byo`. An answers file may carry the front's TLS settings in a `tls` section, and
  `install --given`, `k8s install --given` and `k8s upgrade --given` take install answers, a secret one included, from
  a file or standard input.
- A VM whose first boot took a newer release's OS while its first install waited for what `vm create` sends over SSH no
  longer falls back to the older OS at its next reboot, whose installer refused that install.

## [2026.11.18]

- **BREAKING for an inline gateway**: the analyze API's contract moves to version 2. A response half must state
  `upstream_status`, the HTTP status the upstream answered with. Version 1 is refused. A rewrite caller asking for no
  transformed body now counts as forwarding the original: a change is recorded not applied and an enforce finding is
  answered `block`.
- An analyzed answer carrying an error is recorded as an error, as on the proxied path: its status, finish and detail. A 2xx
  carrying one reached the client, so its row keeps the answer and says **Not applied**; a relayed refusal keeps none.
- A tool call an inline gateway did not stop no longer reads as blocked: it shows **Would block**, an amber card in the
  conversation, with its own filter on the tool calls page, and is counted apart from blocks on the dashboards and the tool
  inventory. A rule's activity still counts it, as a match.
- Inbound screening now reads the text documents the model reads, in a user message or a tool result: Anthropic `document`
  blocks (a user message's title and context too, and a `content` source given as a string), Responses and Chat files, and
  Gemini text blobs. An enforce edit lands in the document, which stays a document.
- Inbound screening now reads the results of tools the server ran, which a stateless client sends back and could forge:
  Responses `mcp_call`, `code_interpreter_call`, `file_search_call` and off-spec `computer_call_output` text, an MCP
  approval's reason, and Anthropic's `mcp_tool_result`, web fetch and code execution results, and a `search_result` block.
- A finding on a message with no text of its own, a document alone or a server-run result, now shows in the conversation.
- A text file's unpadded or line-wrapped `data:` URL is read as the text it encodes, and a Responses message without its optional `type`
  keeps its images and files when it sits among other items.

## [2026.11.17]

- The installer moves to a newer release of its deployment tool. The front, the backup runner and the audit scanner it
  publishes now run fixed versions of their compression libraries.

## [2026.11.16]

- `ssai-stow status` and `ps` name a service that is down, with its exit code, the signal, whether its memory limit
  killed it and that limit. On the VM appliance, the system's `/etc/resolv.conf` now lists the DNS servers, so the host
  and a service on the host's network resolve names, and the appliance journals a service going down. The installer
  moves to a newer release of its deployment tool.
- The database image moves to the official PostgreSQL 18.6 rebuild on Alpine 3.24.4, carrying the libcurl and brotli
  security fixes.

## [2026.11.15]

- `ssai provision` and `ssai status` read OpenCode's configs the way OpenCode does: your home-directory config, a
  repository's own `opencode.json` and `.opencode/opencode.json`, in OpenCode's order. They now name a file in the
  repository that denies the gateway, pins an agent elsewhere or brings the hosted provider back, say whether plain `opencode`,
  `ssai run opencode` or both are affected, and stop warning about `~/.opencode` for a project outside your home
  directory, where OpenCode does not load it.
- `ssai provision` and `ssai status` no longer say OpenCode runs an agent on the provider it is pinned to when your
  rules deny that provider: OpenCode runs it on the default model, so such a pin is not reported.

## [2026.11.14]

- OpenCode configs for the gateway's models, written by the CLI or Web Quickstart, no longer leave OpenCode's own hosted
  provider on offer: its free models appeared beside the gateway's, and a request to one never
  reached the gateway. Both the project and the home-directory form now deny it. `ssai provision`
  and `ssai status` name a home-directory rule that allows it again. Existing setups get the deny on
  their next `ssai sync` or `ssai provision`, or by pasting a new Web Quickstart config. A tenant
  that edited its OpenCode client profile keeps its version, so its admin adds the rule there.

## [2026.11.13]

- Analyzing sessions again stores an identical alert note or issue only once. One the model words
  differently is still stored, because it may be a different finding.
- Analysis start takes an optional time, so a restart can pass one session its provider refuses
  without dropping the rest of that day. The notification for a paused profile dates that session.
- An expert reading both single sessions and clusters no longer skips sessions when only one of the
  two fails: each keeps its own position, and the expert shows the older one.
- A session active while another expert's analysis was finishing a cycle could be passed unread by
  an expert that had already finished; it is now read at the next cycle.

## [2026.11.12]

- An expert analysis whose judge model can no longer be called, because it is not granted to the
  Agent workspace or its provider stopped serving it, now waits instead of skipping sessions: they
  used to be passed over for good. The Dashboard says which model it is, and analysis resumes where
  it stopped once it can be called or another model is chosen.
- The judge model and per-expert override lists offer only models the Agent workspace can call, and
  saving another one is refused. A model saved before its grant was revoked stays shown, with a
  warning.
- An expert profile can restart its analysis from a date, in its new **Analysis start** section:
  today to skip a backlog, an earlier date to analyze sessions again. It names the workspaces it
  covers.
- **BREAKING**: the per-expert **Reset** button and `POST /api/v1/admin/experts/{id}/actions/reset`
  are removed. They said they rescanned every session and rescanned none; use Analysis start.
- A save that fails says which part could not be saved, in a full sentence.

## [2026.11.11]

- An image in a type Anthropic refuses (HEIC, BMP), or a document in a user message the target cannot
  read (anything but a PDF or text, on Anthropic or Chat Completions), no longer fails the whole
  request on another protocol's model: a note takes its place and the request's audit row names it.
- A conversation ending on assistant turns holding only media the target cannot carry no longer ends
  on a note, which Anthropic would read as a prefill: those turns are left out, and the audit row still
  names the media.
- A computer-use screenshot in a Responses request is stored as a media blob in the audit like any
  other image, shows as the client's image on the conversation view, and is refused for a model that
  does not declare vision.
- A Gemini function response's media sent by file reference is held to the model's capabilities, like
  the same media sent inline, and reaches a model of another protocol as a reference where its tool
  results can carry one, or a note the audit row names where they cannot.
- A file in a Chat Completions message is stored as a media blob in the audit like a Responses file.
- A file reference that points at nothing, and a document or file sent only by its label because the
  target has no channel for it, are named on the request's audit row, as is audio the target has no
  channel for. `image/jpg` reaches Anthropic as `image/jpeg`.
- A file reference only its own store can read (a `gs://` object, a Gemini Files API resource) no
  longer fails the request on another provider: a note takes its place and the audit row names it.
- A Gemini request writing its media members in snake case, or a file reference with an empty media
  type, is held to the model's capabilities like any other.
- A Gemini client's tool calls and results that state no `id`, which is optional there, stay paired on
  a Chat Completions model, where the whole exchange used to be left out of the request.
- A file or other part a client attaches that the gateway does not model appears on the conversation
  view as an attachment, named by its kind and media type, instead of showing nothing.

## [2026.11.10]

- A video clip a Gemini client attaches is no longer sent to a model of another protocol as an
  image. A model not declared to take video refuses the request, as before; on a model of another
  protocol declared to take it, the request's audit row names the clip as not carried (in a user
  message, a note takes its place); a Gemini model receives it.
- A Gemini client's image, audio or document attachment written in URL-safe, unpadded or line-wrapped base64
  reaches a model of another protocol in the standard encoding it reads, and is stored with the
  request like any other.
- An image, audio clip or file in an earlier assistant turn that the target protocol has no place
  for is replaced by a note saying so, and named as not carried on the request's audit row, instead
  of disappearing without a trace.
- A text file whose bytes are not UTF-8 is sent as attached to a model of the client's own protocol
  and named as not carried elsewhere, whichever protocol the client speaks, instead of being turned
  into an untyped file no model accepts.

## [2026.11.9]

- A model server whose list really shrank (a router serving four models replaced by an engine
  serving one, or the server pointed at another host) can now be reconciled: the sync **Review**
  offers every model the server no longer lists for removal, however short its list (while one of
  its endpoints does not answer, an endpoint's own short list still removes nothing). Auto-sync and
  **Sync now** still refuse a list under half the server's models, and now say to review the sync
  to accept it; the review warns when it offers removals Sync now would not make. A list that names
  no model at all is never taken as the server's: it removes nothing, even in the review.
- A server with no key on your own host (a local engine) now offers **Sync now**, **Review** and its
  auto-sync switch on the LLM gateway page, like any other server whose models are discovered; a
  keyless server at its provider's own address shows its auto-sync switch, so it can be turned off.
- A deletion's preview (the impact shown before you confirm deleting a user, a provider, a server
  or a server endpoint) is recorded in the admin audit log under its own action, ending in
  `_dry_run`, instead of reading as the deletion itself.
- A text file a Gemini client attaches to its message is read as a text document — sent as text to
  a model of another protocol — instead of as an image.

## [2026.11.8]

- `ssai run` sandboxes agents on Windows: the agent runs as a dedicated local account of yours,
  which reads nothing in your profile but what a run grants it — the tool's folder, program and
  configuration, the trusted roots and any file an `--env` value names — writes only the project and the tool's own folder, and reaches only the gateway and the
  destinations your administrator allows.
  `ssai sandbox setup` creates it once (one administrator prompt) and repairs it when re-run,
  `ssai sandbox setup --check` checks it, `ssai sandbox revoke` takes a project's access back and
  `ssai sandbox uninstall` removes it. A project outside your profile is refused unless
  `--allow-outside-profile` is passed. Claude Code, Codex, Gemini CLI, OpenCode and Goose run there
  with their terminal interfaces.
- The sandbox no longer lets an agent change a project's existing git hooks or configuration, a
  worktree's or submodule's links, `.streamscopeai/`, or rename `.git`, so it cannot rewrite what
  runs when you use git outside the sandbox — on macOS, on Windows and in the container sandbox; git commands
  that write the repository's configuration (`git push -u`, `git remote add`) are refused there. On
  Linux the native sandbox cannot hold them, and `ssai run` says so when it starts.
- `ssai run` works in a git linked worktree: the agent can commit from it.
- The container sandbox now gives a tool provisioned in your home its configuration: it ran without
  it, warning that each file was not a plain file under your home.

## [2026.11.7]

- `ssai-stow audit` names the file each vulnerable package was found in, where the release's
  SBOM records it, and counts a package found in two programs as two findings.
- Each vulnerability exception a release ships past accepts its finding only in the package (and,
  where it sits in one program, the file) it was granted for: the same vulnerability anywhere else
  in the release still stops it.

## [2026.11.6]

- The TLS front and the backup runner the installer deploys are rebuilt without any fixable
  critical or high vulnerability.
- The VM appliance's OS is built on Ubuntu 26.04's current base image.
- Every image, installer and VM disk a release publishes is scanned for known vulnerabilities
  before it is published, and a fixable high or critical finding stops it, unless the fix waits
  on an upstream release and the exception is time-limited and reviewed again at every release.

## [2026.11.5]

- First public release.
