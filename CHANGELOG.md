# Changelog

## 0.6.0 — In development

- Introduce SwiftUI and WinUI 3 desktop windows backed by the shared Rust coordinator.
- Open the overview by default and restore the last selected page.
- Add time-bounded traffic history and connection path inspection.
- Measure UDP egress from the native client on demand.

## 0.5.2 — 2026-12-03

### Profile import and desktop recovery

- Import plain or Base64 Shadowrocket node lists with leading `STATUS=`
  and `REMARKS=` fields. Changes to those fields preserve credential references.
- Show the specific macOS background service waiting for approval and open
  Login Items & Extensions on request. Windows recovery help now gives
  Windows instructions.
- On macOS, distinguish each user's proxy service, check the signed App Group
  before creating its private runtime directory, and accept the System Proxy
  target sent by the desktop during migration.
- Before undoing a tunnel change, verify that the VPN configuration still
  matches. Wait for network settings to clear before confirming a stop and
  allow a fresh start after a failed setup has been fully cleaned up.
- Preserve packet capture timeouts across late or partial collector replies
  and require a separate terminal cleanup acknowledgement.

### Network handling

- Defer subscription and provider downloads while the engine is changing mode
  or its stop is unconfirmed. Cancel an in-flight download when its route changes.
- Preserve a manual stop across shortcut edits and address renewals on the
  same physical network. Wi-Fi rules respect their configured order when the
  network name is unavailable. Windows reports name access and adapter errors separately.
- On macOS, check the physical IPv6 primary when the IPv4 primary is virtual.
  Windows connection diagnostics now observe native network changes before
  comparing results and send the Windows product name in HTTP requests.

### Interface

- Translate the interface text that never reached the language catalogs:
  more than sixty labels, notes and messages now follow the display language
  in Simplified Chinese, Traditional Chinese and Japanese. Among them are the
  version line of the About dialog, which read `版本` in every language, and
  its `Checking…` buttons; the notes under Start at Login on macOS, and the
  message when its state cannot be read; the busy buttons and the unavailable
  state of the Providers page; the latency test's tooltips and the empty
  states of the Proxies page; a profile's source and state on the Profiles
  page and the title of its inspector, which reads `QR code` where it read
  `qrcode`; the legacy maintenance banner; what a credential dialog answers
  to an empty or malformed secret; and the words that log lines put into an
  otherwise translated sentence, such as `on`, `started` and `recovered`.
- Show a profile without groups under `Configured nodes` in the display
  language. The group keeps one name inside the app, so a chosen group stays
  chosen when the language changes.
- Write `Updating…` and `Checking…` on the Providers page with an ellipsis
  character in English too, where they had three full stops.
- Show a node chosen while the core runs as the saved choice once the core
  stops. The choice was saved with the profile, but the Proxies page kept
  showing the node saved before the start until the profile was read again.
- Disable Delete in the context menu of the selected profile and say why.
  The selected profile cannot be deleted, so confirming its deletion kept the
  dialog open and reported the refusal only in the log.
- Read a profile's subscription URL again after its Settings have changed
  it. The Profiles page kept the URL it had read before: the dialog showed
  that URL when it was opened again, so saving it once more, even only to
  rename the profile, wrote the old URL back; and Update in the context menu
  stayed disabled for a profile that had just been given a URL. While the
  change is being saved, the items of the context menu that need the URL
  wait for it, and then for the URL to be read again.
- Offer a profile's Settings only once its subscription URL has been read.
  Settings opened before the read had finished, or after it had failed,
  showed an empty URL field, and saving it, even only to rename the profile,
  removed the subscription URL and made the profile a local one. While the
  URL is being read, or when it could not be read, Settings is disabled with
  the reason, as Update is.
- Keep a profile's subscription URL that was read while the list of profiles
  was read again. Opening the context menu reads the URL, and a refresh of
  the list during that read left the items that need it disabled with
  "Reading this profile…" until the menu was opened again.
- Open the Network settings, turn Allow LAN off and change the log level
  while the page refreshes the saved settings too. Each of the three read
  the settings first and gave up when a refresh began before that read was
  answered, as one does whenever the core changes state: the dialog did not
  open, and the switch and the log level went back to what they were, with
  `null` as the only message in the log.
- Hold the switches of Settings › Engine until the network settings have
  been read. For a moment after the window opened, Allow LAN, Mainland China
  direct, DNS leak protection and WebRTC leak protection were offered and
  drawn off whatever the setting was. They and the Configure button of the
  local proxy port are now disabled with the reason until the settings are
  read and in the window of a legacy maintenance session, as the controls of
  the General page are. A switch held in that window keeps showing a setting
  that was read, where the General page drew IPv6 DNS off; when the settings
  could not be read it is off and says that instead, and the General page
  shows the bind address and the IPv6 DNS state beside it as unavailable, no
  longer as they last were. The same now follows a switch whose own read of
  the settings fails when it is clicked, which used to leave the page showing
  the values it had. The TUN MTU button of the General page shows the reason
  too. Reload From Disk now reads the network settings and the interval of
  automatic subscription updates again as well as the preferences, so
  controls that a failed read holds can be tried again without reloading the
  dashboard.
- Show Allow LAN as it is saved while the core is off. The switch on the
  General and Settings pages went back to off whenever the page found the
  core stopped or could not read its controller, although LAN sharing stayed
  saved and the General page named its address beside the switch. A click
  on it then opened the dialog that turns LAN sharing on, not off.
- Keep a click on one network setting from changing another. The switches of
  Settings › Engine and of the General page show what the core runs with, and
  a click wrote all of the saved settings back with its one change. Once
  anything else had changed `cfw-runtime-settings.json` while the app ran, a
  file that was restored or removed for one, the two were no longer the same:
  a page could show DNS leak protection on, and turning on Mainland China
  direct then turned the protection off, unasked. The app now tells whether
  the saved settings are the ones the core runs with. While they are not,
  both pages hold these controls with the reason and keep showing what the
  core runs with, Allow LAN and its address included, and a click made before
  the page has read the changed file is refused and writes nothing, as is one
  whose read ends once the page holds the controls. Reload
  From Disk shows the saved settings in the network settings form, where
  they are applied as they are or corrected first, and the controls are free
  again once they are in use. The switches that the form does not show stay
  as the core runs them.
- Send a change of one network setting as it is clicked: a switch, the log
  level, or Allow LAN turned off. The page read the settings before it sent
  the change: while an update of a subscription held the profiles, that read
  waited and the click was refused after three seconds, and a start that was
  retrying meanwhile lost its retries to the change. The change is now counted
  as it is clicked, and the settings are read for it once it is counted. While
  the page holds these controls, a click is refused with the reason they are
  held for and changes nothing.
- Close only the dialog an action was confirmed in when that action succeeds:
  the copy of a profile, its name and URL, the credentials it is missing, the
  cleanup of unused credentials, the migration of a legacy profile and the
  opening of the download page of an update. Each closed every dialog, form
  and menu that was open as it ended, so one the user had opened while it ran
  closed with what had been entered in it: another dialog, the network
  settings form, or the shortcuts and network rules. A deletion and a reset of
  the preferences already closed only theirs.
- Keep what was typed in the DNS query when an answer arrives, and show the
  answer of the query asked last. An answer wrote the name and type it was
  asked for back over what had been typed since, and a query that answered
  after a later one replaced that one's answer.
- Keep what is typed on Profiles as the page draws itself again: a link in
  the import box and the edits in the editor of a profile. Both were kept
  only in the page, so each draw of it, at a change of the engine or after an
  import or a save was refused, put back an empty box and the stored profile,
  and Paste URL showed nothing: the page was drawn again as soon as the link
  was pasted. An import empties the box of the link it imported and keeps a
  link typed while it ran. The link is kept out of the page's state and
  markup, as the secrets typed for a profile's credentials are.
- Go to the section of Edit outbounds section or Edit route section only as
  the editor opens. Each draw of the page went to it again and selected its
  name, wherever the user was in the editor.
- Keep the focus and the caret in the field being typed in as a dialog shows
  what it read for itself, such as the answer of a DNS query, and as the page
  is drawn again just after a dialog opened or closed. A dialog that drew
  itself again replaced its fields without their focus and caret, and broke an
  input method's composition in one; the render of the page that followed took
  it for a dialog just opened or closed, so the field being typed in lost the
  focus. A dialog now waits for a composition in its field to end, as the page
  does.
- Open the profile inspector for the profile asked for last, and show what a
  save or an update stored only in the inspector it was pressed in. Each
  inspector opened when its own read ended, so one asked for earlier took the
  place of one asked for later, and a save or an update that ended after its
  inspector was closed, or another was opened, opened it again: in place of
  the one opened since, with what had been typed there. What is typed in the
  editor while a save runs now stays in it, on the profile as that save
  stored it: when an automatic update replaces the profile after the save,
  the next save is refused as a conflict instead of written over the update.
- Draw General and the About page again as the offer of an update is
  withdrawn by an opening of its download page, opened or not, or by an
  automatic check at startup that fails. Each withdrew the offer and drew
  neither page, so General kept the badge of an update no longer offered
  until it was drawn again for something else.
- Join a check for updates from the app menu and one from the page while the
  other is under way. The later one was refused as one already in progress:
  the About dialog said that its check had failed and withdrew the offer of an
  update until the check of the app menu ended, or the app menu reported that
  its check had failed. An opening of the download page of an update and the
  start of its installation now wait for a check under way before they check
  the update again, and a check asked for meanwhile waits for them and is then
  made anew, where either was refused as well.
- Open the credentials of a profile that an import, a save of its editor or a
  drop brought only where they take the place of no other dialog. They opened
  as the import or the save ended, over a settings form open then and in place
  of a dialog opened meanwhile, with what was typed there, and a dialog asked
  for meanwhile then did not open; a drop of several profiles opened them for
  each in turn, each in place of the last. They now open only while no dialog
  was asked for since and none is open, and the log otherwise says how to open
  them from the profile's context menu.
- Open the dialog that was asked for last when several are asked for while one
  still reads. The network settings form, the shortcuts and network rules, the
  review of unused credentials, the network interfaces, the configuration
  preview, the migration of a legacy profile and the subscription URL of an
  invalid profile read before they open, and each opened when its own answer
  came: a late answer took the place of a dialog opened since, with what had
  been entered in it, or opened beside it. A second press of the button of the
  network settings form replaced the form that the first press had opened. A
  dialog that opens at once, the DNS query for one, keeps its place while it
  is open, and dismissing one no longer keeps the shortcuts and network rules
  from opening once their read ends. Connection Info counts among the dialogs
  opened since, also when its page shows it again, and a second press of the
  review of unused credentials while
  it reads joins that read. The app makes one observation of the network
  settings at a time and refused a second meanwhile: the network interfaces
  pressed while one was under way opened nothing, and Settings showed the
  network settings unavailable when its own read came then. Each now waits for
  the next observation, which every read asked for meanwhile shares, and one
  that runs out of time keeps the next waiting until it ends, five seconds at
  most, where the next was refused. Settings shows what the last one found,
  and that the network settings could not be read when that one failed, also
  when only the network interfaces asked for it. A change of System Proxy
  observes them again once it has ended and does not wait for that
  observation, so the switches of the modes, the native switches of General
  on macOS among them, are free while it waits, where they were held until it
  ended.
- Keep what is typed in the DNS query, in the copy and the information of a
  profile and in the dialog of credentials when the page is drawn again while
  they are open. Each render of the page drew them again from what they were
  opened with: what was being typed was lost when the core changed state, for
  one, and the name and URL of a profile when their save failed. The secrets
  typed in the dialog of credentials are put back each into the field of its
  own reference, of the profile it was typed for, and are still kept out of
  the state of the page; they are let go once the dialog is closed or another
  takes its place. A read of the network interfaces or of the configuration
  preview draws only the pages that show what it came to, and no longer takes
  what was typed in the editor of a profile.
- Show what an open dialog reads for itself only in that dialog, while it is
  open. The answer of a DNS query, a check for updates and the failure of a
  migration of a legacy profile opened their dialog again when they came once
  it was closed, over what the user had opened since, and what the vault said
  a profile was missing was shown in the dialog of credentials of another
  profile opened meanwhile.
- Join a check for updates that is asked for on the page while one is under
  way, the automatic check at startup included. The app makes one check at a
  time, and the About dialog asked for meanwhile said that its check had
  failed, as one was already in progress, until the first one ended. An
  opening of the download page that ends once a later check has begun no
  longer withdraws the update that check found, whose download could not be
  opened then. One that ends once a check of the app menu has ended checks
  again, and the app offers what that finds: the app hears of that check only
  as it ends, and cannot tell whether the opening took the update it found.
- Start the core, and apply a change, with a LAN listener at a port the core
  would take otherwise. A start checked the LAN listener against the first
  ports the core tries, 7890 for the proxy and 9090 for the controller, before
  it selected them, and refused saved settings that share at 9090, or at 7890
  with an automatic proxy port, which a change saves while the core listens on
  other ports. A change that leaves the proxy port to the core where the saved
  settings named one was refused for the port it gives up, and one that names
  another proxy port for the port of the controller, which it moves. Both now
  select the ports clear of the LAN listener, and check the listener against
  the ports the core will use.
- Keep the macOS switches of the General page when a reason is long. A
  switch that is held hands its reason to the macOS switch as help text,
  and the app refused the switches when one of those texts was longer than
  1,024 characters, as the message about a settings file that cannot be
  read can be. General then reported `General failed: invalid native
  General switches frame` and drew all six switches itself for as long as
  the window stayed open, also after the settings had been read again. The
  macOS switch now gets the beginning of such a text, and the tooltips of
  the notes on the page still show all of it.
- Keep the macOS switches of the General page when a reason is cut in the
  middle of a character. The page keeps 512 code units of a reason of the
  core, and an emoji, or another character outside the basic plane, takes
  two of them: one that the bound cut in two left its first half at the
  end, which the app cannot read as text. It refused the switches then, and
  General drew all six itself for as long as the window stayed open. The
  page now leaves such a character out whole wherever it bounds a text: the
  reasons of the core, the messages of a refused switch and of a refused
  recovery of the background services, the rows of the log and their
  fields, the summary of an event of the core, the short names of groups on
  the Proxies page and the release notes in the About dialog.
- Show the connections and the lines of a core that already runs when the
  dashboard loads without waiting for the automatic check for updates. After
  a reload of the dashboard with the core running, the Connections page and
  the core's lines on the Logs page stayed empty, and the runtime in the
  status bar stood still, until that check had ended, which takes up to a
  minute when the update server is slow to answer. They now start first.
- Show what the last read found when two reads of the same state answer
  out of order: of the configuration of the selected profile, of the list of
  profiles and of the cleanup of the legacy app. The page reads each again
  when it may have changed, and took the answers as they came, so an earlier
  answer that came last put back what was before: the port General copies
  proxy commands for, the profiles before an import or a removal, or a
  cleanup that had ended, with the controls it holds. An earlier failure
  that came last reported the configuration unreadable or emptied the list
  of profiles. The page now takes the answer to the read it asked last, as
  it does for the state of the core and the network settings.
- Give a notice on the General page the whole row. The notices of the
  background services, while the core is being checked again, while they
  restart and when they need the user, and the reason under a row whose
  control is refused kept their text in the 190-pixel column of the rows'
  names beside an empty one, so a few sentences made a tall, narrow column.
  Every row with nothing beside its text now spans the row, as the notice of
  settings files that cannot be read already did.
- Draw a button that cannot be used as disabled: dimmed, with the cursor
  that says so. Reset Preferences and Save Preferences while the preferences
  cannot be read, Update All and Health Check All on the Providers page, the
  buttons of a dialog while it is busy, those of the migration banner and
  Close All while connections close looked as they do when they can be used.
  The buttons of the pages and the items of a menu also changed under the
  pointer while disabled; they no longer do, and a usable button looks as
  before. Previous and Next on the Proxies and Rules pages at the first or
  last page, and nodes that cannot be chosen, were dimmed already and now
  show that cursor too.
- Describe DNS leak protection in Settings › Engine as refusing the
  connections to port 853 that reach the core in TUN Mode. It said every
  connection, while a query that leaves outside the tunnel, such as one
  scoped to a LAN interface, is not covered.

### Network

- Embed Tailscale 1.106.4 in the engine used by the proxy and Packet Tunnel.
  Compatible peers can negotiate hybrid post-quantum WireGuard handshakes.
  The adapter forwards tunnel packet batches to the selected peer and clears
  the return path when an interface detaches.

- Allow 3000 ms per node in a manual latency test on the Proxies page,
  including for a saved profile while the core is off.
- Report a saved node as unavailable for offline testing when its selected
  route depends on Tailscale. The test keeps the saved selection even when a
  direct route is also available.
- Keep observed WebRTC addresses and the timeout result when running the
  HTTPS checks. An incomplete check qualifies a match as covering only the
  addresses already gathered. On macOS, a network change between or during
  checks marks the UDP result as belonging to an earlier or uncertain route.
- Add Settings › Engine › TCP concurrency, on by default. When a name has
  several addresses, the core connects to them at once and keeps the first
  connection that opens. It used to try one address after another and move
  on only when an address had failed, which for an address that never
  answers took the whole connection timeout. It applies to the TCP
  connections the core opens itself, in every mode, such as those to a proxy
  server named by a domain and to a destination that goes direct. IPv4 and
  IPv6 still start one after the other, at most eight addresses of a family
  are dialled at a time, the attempts that lose are cancelled and a
  connection one of them still completes is closed. A connection carried
  through a proxy and UDP are unchanged, and a Clash profile's own
  `tcp-concurrent` key is not read. A latency test connects to a server as a
  connection does, whether the core runs or not. Release evidence
  projections carry the switch like any other projection. Earlier builds
  refuse a settings file saved with the switch off, so turn it on again
  before installing one.
- Let a start keep its retries when a change other than one of the mode
  comes after it. A start whose first attempt fails in a way it may retry,
  such as a local port that is still taken, tries again. A change of the
  network settings, an edit, import, update, selection or application of a
  profile, an update of a provider's resources, or a choice of a proxy or of
  the proxy mode that came after the start ended that retry: the start failed
  with "a newer network operation superseded this automatic request", and a
  change that had to be applied to the engine was then refused with "the
  current runtime is not ready for an online change". Each now waits for the
  start's outcome and is applied to what the start runs. A stop, a start or a
  switch of the mode asked for meanwhile still ends the retry at once.

### Profiles

- Add Settings › Background controls › Automatic subscription updates, off by
  default: every 6 or 12 hours, every day or every week. While the app runs,
  a subscription is due one interval after its profile was imported, updated
  or saved in the editor, however often a node is chosen or its providers
  refresh meanwhile, and is then downloaded and validated like an update by
  hand. A profile the core is not running is replaced directly. A change to
  the running profile is never applied by itself, nor one to the selected
  profile while a stop of the core has not proven the network Off: the
  profile, the Keychain and the core stay as they are, the profile's card on
  the Profiles page says that new content is available, and Apply update
  restarts the core onto it.
  A background update never starts, stops or restarts the core and never asks
  macOS for authorization. A failed attempt shows its reason on the card and
  is repeated after half an hour. After the computer wakes from sleep, the
  next look waits a minute for the network, and nothing is downloaded while
  the core is held for maintenance. The interval lives in a settings file of
  its own, which earlier builds do not read.
- Keep the time a profile's card shows when a node is chosen in the profile
  or its providers refresh. The card gave the time of the last choice or
  refresh as the time the document was saved; importing, updating and saving
  the profile in the editor still renew it. After a restart the providers of
  the selected profile count from that time too, so one whose interval has
  passed since is downloaded once the core runs.
- Download subscriptions and providers while a Tunnel mode runs a profile
  with fake-IP DNS. The tunnel answers the app's own lookups from its fake-IP
  pool, and the download refused such an answer as not a public address, so
  updating by hand, importing from a URL, refreshing providers and the
  automatic updates all failed, reported as `secure connection failed (TLS
  1.2 or newer is required)`. Fake addresses now answer only lookups that
  arrive through the tunnel, and while a tunnel runs a download asks the
  core's own resolver for the real addresses and, as in every mode, connects
  only to globally reachable ones. It asks the core it started with, and only
  while that core runs: once the core stops or restarts, the download fails
  with `DNS query was not sent: the engine stopped or restarted` rather than
  send its lookups, which carry the controller's secret, to a port the core
  no longer holds. Such a download's connection gets the time the core's
  lookups may take, up to 12 seconds, on top of its own 10, so a slow answer
  no longer ends it as a timeout. The DNS query tool, and lookups through
  the proxy listeners, now get real answers in a fake-IP profile too. A DNS
  lookup that fails or is refused now says so instead of naming TLS.
- Keep the selected profile and the network settings while a stop of the
  core has not proven the network Off. Such a stop left the app asking for
  Off while the ProxyAgent or the tunnel extension might still run the
  profile, and the app then saved changes as though nothing ran: selecting
  another profile, updating, editing or refreshing the providers of the
  selected one, importing a profile to use it, and saving network settings.
  The saved profile and settings then differed from what the engine still
  ran. These changes are now refused with the reason until turning the mode
  off proves the network Off.
- Report a profile change that leaves the core as it is as saved while the
  core's last start has failed. Importing or updating a profile the core
  does not run then ended with `profile committed, but controller identity
  refresh failed`, although the profile had been saved.
- Refuse a Clash subscription that contains a NUL character. The YAML parser
  read the NUL as the end of the document, so the import took what came
  before it and dropped the rest without a word.
- Read a flow sequence that holds a `key: {…}` pair whose mapping has more
  than one entry, as in `[a: {b: c, d: e}, f]`. The import refused such a
  document, saying its mapping keys must be scalars.
- Fail the import when a byte order mark appears anywhere but at the start of
  a Clash subscription. It used to become an invisible part of a key or a
  value.
- Read a block scalar without content lines (`key: |`) as the empty string
  instead of a line break.
- Let a latency test of a stopped core run on a profile whose DNS policy
  names a rule provider, as `rule-set:` does in a Clash `nameserver-policy`.
  Since 0.5.1 the test declares the provider's rules as an inline rule set,
  but the test's engine admitted no rule-set declaration, so every node of
  such a profile still failed its test, on macOS and on Windows. The engine
  now admits the inline sets a test declares and still refuses a set it would
  have to read from a file or fetch.

### Reliability

- Refuse a named pipe or a device found in the place of one of the app's
  files instead of waiting on it. The app opened such a file before it
  looked at what it was, and opening a named pipe waits until another
  program opens it too. A pipe left where the app keeps its settings, by
  another program or by mistake, kept the app from finishing its startup,
  and one where it keeps its profiles, the records of an update or what it
  takes over from the earlier app held whatever needed that file for as
  long as the app ran. The same held for a pipe chosen or dropped as a
  profile to import, and for one in the place of the log of the installer of
  an update. On macOS a pipe in the place of the folder where the core keeps
  its working files in System Proxy or Tunnel mode held the start of the
  core, and one in the place of a file of the earlier app's background
  services held the check made before taking over from them. Such a file is
  now refused at once, as a symbolic link already is.
- Open the dashboard when a settings file of the app cannot be read, and
  offer to replace it with its defaults. The preferences, the network
  settings, the shortcuts and network rules, and the interval of automatic
  subscription updates are read strictly, so a file that a later build saved,
  or that was edited by hand or restored from elsewhere, can be refused whole.
  So can network settings that the app could not start the core with, such as
  a TUN MTU outside 1280–9000, and shortcuts and network rules that it would
  not save, such as network rules turned on with none listed.
  Preferences or network settings that could not be read kept the app from
  finishing its startup; shortcuts and network rules that could not be read
  did not start, and an interval that could not be read kept background
  updates off. Nothing in the app could repair any of them. Now the app starts
  in the language of the system while its preferences cannot be read, without
  restoring or keeping the size and place of its window; General and Settings
  name each file that cannot be read and why, and its settings stay held; no
  mode of the core starts while the network settings cannot be read, nor
  after a repair by hand until the network settings form applies them.
  Replace…, once confirmed, renames such a file in its folder to
  `<name>.unreadable-<UTC time>` and saves the defaults in its place; network
  settings the core already uses stay in use until the defaults are applied.
  A replacement of the preferences keeps the Start at Login registration that
  the system reports. A file that is refused for what it is rather than for
  what it holds, such as one with a second link, is not replaced. Shortcuts
  and network rules repaired by hand start once their dialog saves them.

### Security

- Add Settings › Engine › WebRTC leak protection, off by default. In TUN Mode
  the core refuses the STUN the tunnel captures outside Direct mode, so a
  page cannot ask a STUN server through it which address this Mac's traffic
  comes from: neither the real address, through a server that is routed
  directly, nor the proxy's exit,
  through a proxied one. It also refuses UDP to the seven mail ports the core
  never inspects, where a STUN server would go unrecognised. Calls and other
  peer-to-peer connections that rely on STUN go through a relay over TCP or
  TLS instead, or fail. The switch changes nothing in System Proxy mode,
  where a browser's WebRTC traffic never passes through the app, and nothing
  in release evidence projections. It does not hide an address a browser
  reads from the Mac's own interfaces once a page has camera or microphone
  permission. Connection diagnostics preserves UDP exits observed before a
  timeout and reports incomplete verification. If CFM changes routes during
  the check, collected addresses stay visible on request and the route must
  be checked again. An observed exit under
  protection raises a warning even if gathering later times out. Earlier
  builds refuse a settings file saved with it on, so
  turn it off before installing one.
- Refuse a node, a DNS server or a WireGuard address written as an
  IPv4-mapped IPv6 address, such as `::ffff:127.0.0.1`, when the IPv4
  address it carries is one the app already refuses: loopback, link-local,
  multicast, broadcast, a documentation range or the range the tunnel
  reserves. The core dials such an address as that IPv4 address, so a
  profile could still point a node at this Mac's loopback. A mapped public
  address is admitted as before. A stored profile with such an address is
  now listed as invalid: it can no longer be selected or updated, only
  deleted. A subscription's card also offers Show subscription URL, so its
  address can be kept to import it again once its provider has corrected it.
- Require a second signature on every update. Besides its minisign
  (Ed25519) signature, an update archive now carries an ML-DSA-65
  signature (FIPS 204, a post-quantum scheme) over its name and SHA-512
  digest, and the app installs an update only when both verify against the
  two public keys built into it. Neither signature admits an archive
  alone, so a forged update has to break both schemes. The second
  signature travels in the comment line of the signature file, which
  versions up to 0.5.1 do not read, so build 51006 of 0.5.1 updates to this
  version as before. Build 51005 follows an update feed that stays on 0.5.1,
  so on that build install this version from the DMG once.
  An update refused for its second signature says so with a code of its
  own, `ml_dsa_signature_invalid` or `ml_dsa_signature_mismatch`, and like
  every update that fails authentication it is not offered again until the
  app restarts or the published signature changes.
- Check the signature file of an update before its archive is requested. A
  file that is not one, names another archive, lacks its ML-DSA-65 signature
  or was made with another minisign key now refuses the update at once, for
  its authentication. While the archive could not be reached, such an update
  failed as a network failure instead, and was offered again.

### Supply chain

- Build the macOS and Windows engines with Go 1.27.5, x/net 0.64.0 and
  pkg/sftp 1.13.13. The updates fix HTTP proxy connection reuse, resource
  exhaustion in request and JSON processing, and a race in the SFTP server.
- Move the Rust crates to the newest releases their requirements allow,
  among them wry 0.57.2, rustls-webpki 0.103.17 with webpki-root-certs
  1.0.12, mio 1.2.5 and uuid 1.29.2. wry 0.57.2 cancels a file upload on
  macOS instead of panicking when the open panel cannot be created.
- Move the crates pinned to an exact version that have a newer release: the
  single-instance plugin 2.5.5 and cc 1.11.2. Tauri stays at 2.12.3 with
  tauri-build 2.7.2, because `static_vcruntime` 3.0.0 still ships both
  `README.md` and `Readme.md`.
- Read Clash subscriptions with saphyr-parser 0.3.4 instead of 0.1.2.
- Build the interface with Node 26.13.1 and npm 12.2.2, run the release tools
  on Python 3.14.10, and audit the Rust graph with cargo-audit 0.23.0.
- Audit only the Rust packages that a build can include. The audit of each
  program covers every crate of the workspace, with all features, built for
  that program's target. Cargo keeps an optional dependency that only a weak
  feature names, such as chrono through serde_with, in Cargo.lock without
  building it, and the target audit failed on `RUSTSEC-2026-0543` (chrono is
  unmaintained) although neither program includes chrono.
- Update `url` to 2.5.9, with `form_urlencoded` 1.2.3, which it requires,
  for RUSTSEC-2026-0592. In `url` 2.5.8 and earlier, `Url::origin()` called
  itself once for every `blob:` prefix of a URL, so a URL with thousands of
  them could overflow the stack and abort the process. Neither program calls
  `Url::origin()`, directly or through a dependency, but the audits of both
  programs fail on the advisory. `url` 2.5.9 also writes a `^` in a path as
  `%5E`, as the URL Standard asks, and no longer takes quadratic time to
  parse a path of many `..` segments.
- Update `cookie` to 0.18.3 for RUSTSEC-2026-0594. `cookie` 0.18.2 took the
  nonce of a private (encrypted) cookie from a random generator that a
  forked process continues from the same buffered bytes, so the first
  private cookies of a parent and of its child could repeat a nonce, which
  breaks their encryption. Neither program builds that code: Tauri and wry
  use `cookie` for its cookie types, without the `private` feature. The
  audits of both programs fail on the advisory all the same.
- Update `fips204` to 0.5.1 for [RUSTSEC-2026-0682](https://rustsec.org/advisories/RUSTSEC-2026-0682.html)
  in the app and the isolated release verifier. This fixes a possible
  arithmetic overflow during ML-DSA verification.
- Verify the second update signature with `fips204`, built for
  ML-DSA-65 alone, in the app and in the release verifier. It brings
  `sha3` 0.10.9, `keccak` 0.1.6, `rand_core` 0.6.4 and `zeroize_derive`
  1.5.0. Releases are signed with Apple CryptoKit, so the signer and the
  verifiers are separate implementations. The key seed stays in the
  release Mac's login Keychain, in an item that trusts no application.
  Updater packaging and the key possession proof each add the second
  signature and check both with the source-pinned verifier before
  anything is sealed.

## 0.5.1 — 2026-11-11

### Build 51006

- Add Settings → Installation identity → Recover and restart for a new macOS
  account or a lost local Keychain identity. Recovery requires system user
  authentication and proven network Off, advances the account's lineage above
  the Authority's replay cursor, and restarts before networking can resume.
  Other accounts' credentials and the root replay history remain intact.
- Mark connection diagnostics stale when the routing mode changes. A new UDP
  check does not compare with HTTPS results from the previous mode.
- Retry one refused GlobalAuthority registration after a completed service
  unregister during upgrade, after proving that the Tunnel and both services
  are still Off.
- Keep the product version at 0.5.1. Install this build from the DMG when
  replacing build 51005. From this build onward the updater can offer newer
  builds of the same product version.
- Match the running executable's build when admitting an update and reporting
  its result after relaunch. An interrupted same-version update reports its
  failure even when the old and new product versions match.
- Build with Go 1.27.4 and rustix 1.1.6 to address GO-2026-6859 and
  RUSTSEC-2026-0486.

### Build 51005 — 2026-11-07

### Interface

- Add an on-demand Connection diagnostics tab beside the live connection list:
  system/CFM exit addresses, IPv4/IPv6, service HTTP responses, optional IP
  information and attributed network risk indicators, authoritative DNS resolver
  observations and WebRTC UDP exits.
  Addresses start hidden; failures and unavailable data remain explicit. These
  observations do not claim account eligibility or a service's own trust score.
  Correct the IP visibility control for screen readers.

- Continue a TUN Mode start by itself once the extension is allowed. The row
  showed `Needs approval` with the `Approve…` button, and after the extension
  was allowed under System Settings › General › Login Items & Extensions
  nothing happened until `Approve…` was clicked again: macOS reports the
  approval only to the activation request, which the start had already left.
  The app now waits for that request's answer and repeats the start when the
  extension is allowed, unless TUN Mode was turned off or the engine changed
  in between. The wait lasts up to about an hour; `Approve…` still repeats the
  start at once, and the row's note says so.
- Keep a page where it was scrolled when it refreshes. Every refresh rebuilt
  the page together with the list that scrolls inside it, so switching a
  setting, a status update or opening a dialog sent Settings, Profiles, Rules
  and the other long pages back to the top. A page now keeps its scroll
  position across refreshes and dialogs, and an open dialog keeps its own
  while it stays open; another page, or a dialog opened again, still starts at
  the top.
- Let the node of a profile that declares no selector group be chosen while
  the core is off. Such a profile runs behind the app's own selector,
  `cfw-proxy-selector`, but until the core ran the Proxies page listed its
  nodes without a group to choose from. The page now shows that selector with
  the saved choice, and a node chosen there is saved with the profile and used
  at the next start.

### Profiles

- Add the `tailscale` node. The Mac joins a tailnet with an auth key kept in
  the credential vault and sends the traffic routed to the node through one
  exit node (`exit_node`), with optional `control_server` (an https URL, for
  Headscale), `hostname`, `accept_routes` and `exit_node_allow_lan_access`.
  The node never advertises routes or an exit node, runs no Tailscale SSH
  server and takes no Taildrop, in the profile and at import; a sing-box node
  list's `endpoints` entry imports with its `auth_key` moved into the vault.
  Each runtime keeps the node's state under its own working directory, so use
  a reusable auth key, and the latency test measures the node only while the
  core runs its profile. Earlier releases reject profiles that carry the node.

### Reliability

- Recognize retained signed background services after a manual app replacement.
  Previously the new app could fail at startup with `IdentityRejected` while old
  services remained alive at the replaced pathname. Original sealed metadata is
  checked against the running code before the existing Off proof and ordered
  service handoff. Unknown identities, equal-build re-signs and downgrades remain
  rejected.
- Validate macOS TUN MTU against the native 1280–1500 range before saving or
  switching modes. Previously the settings editor accepted values up to 9000,
  which could fail only after stopping the existing proxy. Old saved values
  remain visible for correction; proxy-only operation and stopping stay available.
- Give every node of a latency test its whole timeout. The engine a test
  starts was held to the same deadline, so a large profile tested at a short
  timeout on a busy Mac could fail as a whole while that engine was still
  starting. The timeout now runs from when the engine has started.
- Let a latency test run on a profile whose DNS rules or DNS policies name a
  rule set. The test's engine keeps no rule-set cache, and declaring the
  remote sets would fetch them through the node under test before every
  measurement, so the test now leaves out the DNS rules that name any rule set
  other than an inline one, together with a response rule that depended on one
  of them, and declares the inline sets the remaining rules name; the queries
  those rules matched fall through to the rules after them. The profile the
  core runs is unchanged. Before this, every node of such a profile failed its
  test with `rule-set not found`.
- Start a profile whose DNS policy names a rule set declared after an inline
  one. The engine registers rule sets one by one and checked every DNS policy
  while an inline set registered, before the sets declared after it existed,
  so such a profile was refused with `rule-set not found` for a set it does
  declare. The policies are now checked once every rule set is registered, and
  a policy that names an undeclared set is still refused.
- Refuse a runtime settings change while a legacy cleanup is pending, and say
  to finish the cleanup first. Until the cleanup completes, the cutover
  journal's replacement settings govern every start, so a change made in that
  phase was saved and shown but ignored at the next launch, and recovery then
  stopped because the engine's settings differed from the journal's.
  Appearance, language and Login Item are not engine settings and can still be
  changed.
- Keep the node chosen on a profile that declares no selector group. The app
  runs such a profile behind a selector of its own, but a choice made there
  was refused with `selection requires a saved selector group` before it
  reached the core, so an outbounds-only profile could only use its first
  node. The choice is now applied to the running core, saved with the
  profile, and used as that selector's default at every later start; a saved
  choice that names a node the profile no longer declares is reset and
  reported, as for a saved group.

### Security

- Add Settings › Engine › DNS leak protection, off by default. In TUN Mode
  the core refuses every connection to port 853, so DNS over TLS or DNS over
  QUIC that an app or a system setting carries itself cannot pass names
  around the core's DNS and falls back to plain DNS, which TUN Mode always
  hands to the core: the app's encrypted DNS through the selected route, or
  the profile's own DNS policy when it declares one. DNS over HTTPS shares
  port 443 and is not covered. The switch changes nothing in System Proxy
  mode, where the app never writes the system DNS, nothing in release
  evidence projections, and nothing about Mainland China direct, whose
  mainland names are still resolved by encrypted DNS in mainland China
  dialled directly. Earlier builds refuse a settings file saved with it on,
  so turn it off before installing one.

### Supply chain

- Build the network engine from sing-box 1.14.4 instead of 1.14.2. The Go
  modules it requires directly move to their newest releases, among them
  `golang.org/x/crypto` 0.58.1-0.20261009181718-2f1f834330b2,
  `golang.org/x/net` 0.62.0, gRPC 1.84.0 and
  uTLS 1.8.8; sing-box's own modules stay at the versions released with it.
- Resolve GO-2026-6860 and GO-2026-6866 with `x/net` 0.62.0. The affected
  `x/net/html` package was absent from the macOS libbox compilation graph.
  The selected `x/crypto` revision moves the retired OpenPGP package out of
  that module; it does not repair OpenPGP, which remains unused by the engine.
- Update Brotli to 1.2.7 and klauspost/compress to 1.20.2 for GO-2026-6888
  and GO-2026-6865. These fix malformed compressed streams that could cause
  excessive allocations or a decoder panic; both affected libraries were
  reached by the macOS and Windows engine vulnerability scans.
- Build with Rust 1.99.1 instead of 1.98.1. Release builds accept only that
  exact toolchain.
- Build the app, and the release copies of XcodeGen and the Tauri CLI, with
  Xcode 27.2 (27B52) instead of Xcode 27.1 (27A9275). Release builds accept
  only that exact Xcode.
- Move the Rust crates to the newest releases their requirements allow,
  among them tokio 1.54.1, hyper 1.12.0, uuid 1.29.0, and the Tauri runtime
  2.12.2 with wry 0.57.1.
- Move the crates pinned to an exact version to their newest admissible
  releases: Tauri 2.12.3 with tauri-build 2.7.2, the single-instance plugin
  2.5.4, the global-shortcut plugin 2.4.1 and cc 1.10.0, with the Tauri
  JavaScript API 2.12.4. The pinned Tauri CLI that builds and signs the
  release moves to 2.12.4. Tauri 2.12.4 and 2.12.5 require tauri-build 2.7.3
  or later, which depends on `static_vcruntime` 3.0.0; that crate ships both
  `README.md` and `Readme.md`, which cannot be vendored byte for byte on the
  case-insensitive release volume, so those releases stay out until the crate
  is republished.
- Build the interface with Node 26.12.1 and npm 12.2.1, run the release tools
  on Python 3.14.9, and scan the engine's Go graph with govulncheck 1.9.0.
- Build the packet-evidence endpoint with Go 1.27.3, the release that fixes
  GO-2026-6809 in `crypto/x509`, instead of 1.27.2. The endpoint keeps its
  own toolchain pin; the rebuilt binary rebinds the installer, the three GCE
  instance identities and the endpoint policy, and the instances run the
  earlier binary until the installation transaction is rerun on each of them.
- Build the network engine with `with_tailscale` and the `ts_omit_*` tags of
  the upstream Apple client, which leave out the Tailscale log upload, SSH
  server, Taildrive, Taildrop, web client and platform integrations the Mac
  never uses.

## 0.5.0 — 2026-10-17

### Interface

- Use native SwiftUI components in the existing interface, preserving the
  page layout, settings handlers and network controls: the Profiles menu, the
  Network settings form, the General switches, and the profile deletion,
  settings reset and information prompts.
- Refresh only the status bar of the General page when connection updates
  arrive. The page is no longer rebuilt once a second while the core runs.
- Draw the window as Liquid Glass: the window is transparent with its title
  bar hidden, and a native backdrop under the page carries the glass slab, the
  frosted sidebar and workspace panels, the sidebar cards and the selected
  navigation item at the rectangles the page measures. The page keeps its
  layout and texts, shows glyphs beside the navigation labels and its slogan
  beside the header, and paints its own backgrounds whenever the host does not
  show the glass. The transparent WebView uses Tauri's macOS private API.
- Show the engine's own version string on the General page, keep the
  Connections and Logs toolbars on one line or wrap them whole instead of
  squeezing their labels, and use the ordinary hint colour for the Profiles
  import note.

### Reliability

- Keep the automatic proxy and controller ports, 7890 and 9090 by default,
  when switching from TUN to System Proxy or Local Proxy. The tunnel's engine
  runs as root, and the connections it had just closed kept those ports
  reserved against the user's proxy agent for about thirty seconds, so the
  switch failed several times and then moved to 7891 and 9091 without saying
  so, breaking shells and tools set to the old port. The engine's loopback
  listeners now let the agent take the same port back at once, while a port
  that is still being listened on stays refused.
- Read the process table on macOS 27, where `ps` prints the `nobody` user's
  uid as `-2`. Starting the core, saving runtime settings and recovering
  background services no longer fail on such a row.
- After an installation or update, the dashboard asks for background service
  recovery by itself a few seconds after launch and, if that still fails,
  explains the steps to take instead of showing the raw reason.
- Keep a running core published while its status reads miss: a read that
  times out, finds a busy authority or an unavailable service is retried for
  three polls before the page says anything, the page then explains that the
  core's state is being confirmed instead of calling it failed, and the
  attested runtime returns on the next exact observation. A busy or unanswered status read at
  launch is re-observed by the dashboard's own recovery like an unproven
  cleanup. Mode switches prove the global Off barrier with the operation
  deadline instead of the two-second poll deadline.
- Retry an automatic proxy port once in place before moving to the next
  candidate: the listener a mode switch just stopped may still be closing, so
  the port no longer drifts from 7890 after switching System Proxy or TUN.
- Say what to do when System Proxy authorization times out or is cancelled:
  turn the switch on again and approve the macOS prompt.
- Refuse a Reality node without a uTLS fingerprint when it is imported or
  saved, naming `outbounds[N].tls.utls`, instead of storing a profile the core
  then cannot start. The Clash `client-fingerprint` (or the document's
  `global-client-fingerprint`, below), link `fp` or sing-box `tls.utls` must
  name one; the app never picks one for the node. A profile an earlier
  build stored with such a node is listed as invalid, as below.
- List a stored profile that fails the current validation on the Profiles page
  as invalid, with the validator's message, instead of failing the whole
  profile list. Other profiles can still be imported, selected, started and
  deleted. An invalid profile cannot be selected or started and nothing is
  chosen in its place; while it is selected, System Proxy and TUN refuse with
  its message. Delete removes it, and deleting the selected one needs the
  core stopped and leaves no profile selected. A subscription's card shows its
  URL on request so it can be imported again first. Credential cleanup is
  refused, naming the invalid profiles, until they are deleted. Corrupt,
  unsafe or digest-mismatched entries still block the profile list as before.
- Honour a Clash document's top-level `global-client-fingerprint` as Mihomo
  did until v1.19.27 removed it: a TLS VMess, VLESS (Reality included),
  Trojan or AnyTLS node without a non-empty `client-fingerprint` of its own
  gets that uTLS fingerprint, so such Reality nodes import again. Earlier
  builds ignored the key, so updating such a subscription switches those
  nodes from standard TLS to the named browser ClientHello. A node's own
  value wins, and `client-fingerprint: none` now keeps standard TLS instead
  of failing the import. A global `none` or empty value sets nothing; any
  other value the app does not support fails the import and names the key.
  HTTP, Hysteria2 and TUIC nodes never take it, and a V2Ray QUIC node that
  would take it fails like an explicit fingerprint there. Proxy providers
  store the value so refreshing them applies it again; a profile that stores
  it cannot be loaded by an earlier build, and providers imported before
  this version keep standard TLS until the subscription itself is updated.
- Importing typed profile JSON (nodes with `credential_ref`) whose fields are
  well formed but fail validation, such as Reality without uTLS, names the
  field and the reason, as saving it in the profile editor does, instead of
  reporting that the JSON does not match the sing-box node-list schema.
- Connect to Reality servers that require the post-quantum X25519MLKEM768 key
  share, as Xray releases from v26.9.8 do. A node opts in with Clash
  `reality-opts.support-x25519mlkem768: true` or sing-box
  `tls.reality.support_x25519mlkem768: true`; the `chrome` uTLS fingerprint is
  then required, because only its hello carries that share. The option is off
  by default because older servers may mishandle the hybrid share. A profile
  saved with it is rejected by earlier builds, which do not know the field.
- Import the Hysteria2 options of the sing-box 1.14 runtime: a randomized hop
  interval (Mihomo or link `hop-interval: 15-30`, sing-box `hop_interval_max`),
  gecko obfuscation with optional packet-size bounds, and a BBR profile that
  cannot be combined with an upload rate, which would select Brutal. A hop
  interval under five seconds, which the runtime never dialed, now fails
  import, and a stored profile with one is listed as invalid. Profiles saved
  with the new options are rejected by earlier builds.
- Import a Clash node's `ech-opts` with an inline base64 `config` as ECH with
  TLS 1.3. A node without one, which Mihomo would look up over DNS, and
  `query-server-name` fail import instead of sending a plaintext ClientHello.
- Import Clash `GEOSITE` rules, including in classical rule providers, as
  site-category rule sets named as SagerNet/sing-geosite publishes them
  (`google@!cn` included). Such profiles were refused before. A profile may
  name at most 256 distinct GeoIP and GeoSite datasets, and a DNS selector
  naming a dataset that cannot exist now fails at import instead of at engine
  start. Profiles saved with GEOSITE rules are rejected by earlier builds.
  Each GeoIP and GeoSite dataset is downloaded during the first start with the
  profile, separately for System Proxy and TUN, and that start must finish
  within about 11 seconds (see the bounded engine start below), so with many
  datasets or a slow route it may fail; datasets that finished are cached, so
  a retry downloads only the rest. A GEOSITE name that only Mihomo's MetaCubeX
  datasets publish imports, but its dataset cannot be downloaded, so every
  start with the profile fails.
- A stored profile whose DNS `geosite` selector names a dataset in a form
  sing-geosite never publishes (for example with `_`, a leading `!`, `-` or
  `@`, more than one `@`, or an empty or malformed attribute after `@`), which
  could never download, or that names more than 256
  distinct GeoIP and GeoSite datasets, now fails validation when it is loaded
  and is listed as invalid, as above.
- Add Settings › Engine › Mainland China direct, off by default. In Rule mode
  it sends mainland China destinations that no profile rule matches DIRECT
  (GeoSite `cn`, then GeoIP `CN` after a lookup; GeoSite `geolocation-!cn`
  keeps the profile's final route), and for profiles without their own DNS
  policy it resolves mainland names through DNS-over-HTTPS in mainland China,
  dialled directly, while other names use Cloudflare and Google through the
  proxy. It applies only when the selected route is remote. Its rule sets
  download through that route during the first start with each profile, which
  must finish within about 11 seconds; while they cannot be downloaded in time
  the start fails, the setting is left unchanged, and the app restores the
  previous core unless the failed engine cannot be closed. In TUN, without
  fake-IP, mainland traffic is matched by GeoIP after the app's DNS answers.
  General names the switch in its GeoIP Database row. Earlier builds refuse a
  settings file saved with it on, so turn it off before installing one.
- Bound every engine start, System Proxy and TUN alike, at 11 seconds from
  the moment the ProxyAgent or the tunnel extension receives it. Uncached rule
  datasets download inside the start and had no time limit of their own: a
  System Proxy start that downloaded for more than 5 seconds outlasted the
  app's wait for the ProxyAgent and failed, and past about 10 seconds the
  rollback could not stop the engine that was still starting, so the network
  Authority quarantined the start until the Mac restarted. A TUN start
  that stalled the same way met the same rollback after its 20-second
  readiness wait. Such a start is now interrupted, even while the engine is
  still being built from a large profile, and fails with "The engine did not
  finish starting in time"; datasets that finished are kept, so a retry
  downloads only the rest, while one that cannot download within the limit on
  that route never will. The app waits up to 18 seconds for the ProxyAgent's
  start reply. A TUN start that times out is reported as soon as the
  extension stops instead of after the 20-second readiness wait, unless macOS
  took several seconds to launch the extension, as it can on the first start
  after installation; that start still ends in the readiness timeout. A user
  switch, sign-out or lost Authority connection during a start still waits for
  the start to end and can still quarantine it.
- Let the engine close after a start that failed before it began watching the
  network, for example because its cache file could not be opened. Closing
  failed, so the ProxyAgent or the tunnel extension could neither stop nor
  start the engine again until it was restarted.
- When libbox cannot close an engine, after a failed or interrupted start or
  at a stop, the ProxyAgent or the tunnel extension now reports it and ends
  its process, so macOS releases the listeners, connections and descriptors
  that close left open. libbox closes an engine only once, so retrying the
  close could never succeed, and what it left open stayed open while the
  process ran. A close still unfinished 2 seconds into a stop, and an
  interrupted start still inside the engine 5.5 seconds after its deadline,
  count the same: they no longer hold every later reply and stop without
  end. The ProxyAgent ends only once it has restored the system proxy
  settings it changed, and no sooner than 11 seconds after it started, so
  macOS starts its successor at once instead of holding the app's next
  requests for up to 10 seconds. While it cannot restore them it keeps
  running, and tries again whenever the macOS password prompt that turning
  System Proxy off, quitting the app and recovering background services show
  is approved; after the Mac restarts, that prompt also restores what an
  earlier ProxyAgent left. The
  extension ends once it has answered the stop that macOS asks for after
  receiving its report, or 2 seconds after the report when macOS asks for
  none, and it refuses every start until then; a failure during a stop macOS
  asked for is reported with that stop's answer. The failure is reported as
  "Global cleanup could not be proven", also by a System Proxy or Local Proxy
  stop, which reported a rejected configuration, and by a Tunnel start as soon
  as the extension reports it rather than after the 20-second readiness
  timeout, unless macOS has not received that report when the extension
  ends. The network Authority then accepts no start until cleanup is
  proven. Once the ProxyAgent or the extension has ended, it releases the
  start as its restart would, so turning the mode off proves the network Off
  again instead of having to wait for the Mac to restart. Until the network
  Authority restarts, as it does when the Mac restarts, only the app of the
  user who turned System Proxy on, signed in at the console, can prove its
  settings restored. After such a restart another user's app can prove the
  network Off, but it cannot start the network itself (see Known
  limitations), and settings the first user's System Proxy left can still
  point at its closed port until that user approves the prompt again, or an
  administrator clears them.
- A profile check whose engine instance cannot be closed now fails with an
  error that may be retried, instead of passing while the instance stayed in
  the ProxyAgent; every proxy, group and inbound the app writes closes. A
  profile check or latency test whose engine panics while closing fails
  instead of ending the ProxyAgent.
- A profile check or offline latency test that hangs inside the engine no
  longer holds the ProxyAgent's other replies, nor leaves it unable to check
  or test until the Mac restarts. A check answers within 3.5 seconds and a
  latency test within 3.5 seconds beyond its timeout, with an error that may
  be retried, so a check that takes between 3.5 and 5 seconds, which passed
  before, now fails with that error, and keeps failing on a Mac that always
  takes that long for the profile; the largest profile the app writes checked
  in about a second on the development Mac. One still running 30 seconds
  later counts as hung, and a check or latency test whose instance could not
  be closed counts the same: the ProxyAgent then refuses checks, latency
  tests and starts with an error that may be retried, keeps a running System
  Proxy until it is turned off, then ends, and macOS starts a fresh one. A
  ProxyAgent whose engine could not be closed refuses checks and latency
  tests too.
- Turning System Proxy off restores the network settings before the engine
  stops. If macOS does not take them, System Proxy keeps running and can be
  turned off again, instead of leaving the Mac's proxy settings pointing at
  127.0.0.1:7890 with nothing listening there, which cut off every app that
  uses them. Once the settings are restored the engine stops even when the
  network Authority cannot order the stop yet, and turning System Proxy off
  again finishes it. A ProxyAgent from before an update, or one whose
  version the app cannot verify, stops as it did. A stop the system forces,
  at a user switch, a sign-out or a lost Authority connection, and the
  clean-up after a failed start still stop the engine even when the settings
  cannot be restored.
- Turning System Proxy off after its engine stopped on its own while its
  settings could not be restored completes once the macOS prompt is approved,
  instead of failing, and holding back every start, until the user signs out
  or the Mac restarts.
- A ProxyAgent that has to end, because its engine could not be closed, its
  stop was quarantined or a check left the engine stuck, no longer cuts off
  answers it still owes, such as a password prompt being answered or a
  check: it ends once every request it received is answered, waiting at most
  as long as the app waits for that prompt.
- Recover background services first shows the macOS password prompt when an
  ended System Proxy left its settings behind, and restores them; cancelling
  the prompt or leaving it unanswered ends the recovery with a message saying
  so. With nothing left to restore it shows no prompt.
- Turning System Proxy off after the network Authority restarted completes
  instead of failing every time until the app is relaunched: the ProxyAgent
  asks the Authority about its own lease and, once the Authority says it no
  longer holds it, finishes the stop as Off. The Authority answers only about
  the asking ProxyAgent's own lease, checked against the connection's
  identity, and says it is not ready, rather than that the lease is gone,
  until it has read its journal. A ProxyAgent whose stop the Authority
  quarantined ends after its reply, so the Authority can lift the quarantine
  once it sees that process end, and one whose stop failed for want of the
  restore rights completes it once the prompt is approved.
- A stop that waited while another copy of the app started the network again
  no longer fails, and blocks every start, until the app is relaunched: once
  the network Authority has moved past that stop's generation, the stop ends
  as soon as its own engine is Off. While another user's app holds the
  network, the status reports it busy, which a later read settles, instead of
  a rejected identity.
- Report owner failures by their own meaning instead of as a rejected
  configuration when they are no fault of the profile. A network Authority
  error that the ProxyAgent passed on broke its reply, so the app reported it
  as unavailable; it now reports the Authority's own error. A failure the app
  does not know reports an internal error, or unavailable when it may be
  retried; one whose retry flag contradicts its code, or a stop for another
  generation than the one the ProxyAgent runs, reports a rejected identity; a
  start or stop that overlaps another reports busy; an engine slot, process
  boundary or request the owner cannot take reports an internal error; an
  invalid tunnel start ticket reports an invalid ticket, a tunnel extension
  that cannot reach the network Authority reports that, and a tunnel status
  the app does not know reports unavailable; and a System Proxy listener that
  never became ready reports a runtime failure.
- A System Proxy or Local Proxy stop no longer reports a rejected
  configuration when the ProxyAgent has no record of it, for example because
  the ProxyAgent ended as above or crashed: the stop completes if the
  ProxyAgent had confirmed it to the network Authority, and otherwise reports
  that global cleanup could not be proven.
- Import a Hysteria2 link's `pinSHA256` certificate pin as the node's
  `certificate_sha256` pin: 64 hex digits in either case, optionally separated
  by `:` or `-` as the official client accepts. The pin replaces CA trust for
  that node but still requires its server name and validity period, and that
  the certificate permit server authentication. The name, the link's `sni` or
  else its server address, must be in the certificate's subjectAltName: Go has
  ignored the Common Name since 1.15, so a certificate made by `openssl req
  -x509 -subj "/CN=…"` without `-addext subjectAltName` fails with "pinned
  certificate does not identify the configured server". The `insecure=1` that
  the official client pairs with a pin is accepted beside it and never stored;
  without a pin it still fails import. An empty, malformed or repeated
  `pinSHA256` fails import; such links previously failed with an
  unsupported-parameter error. The profile stores the existing pin field.
- Accept a Clash node's `skip-cert-verify: true` beside a non-empty
  certificate `fingerprint`, and a sing-box node's `tls.insecure: true` beside
  a certificate or public-key pin. Mihomo, and upstream sing-box for a
  public-key pin, verify such a node against the pin anyway, so the import
  keeps the pin as its only trust anchor, with the same name, validity and
  server-auth checks, and never stores the flag; without a usable pin either
  flag still fails import.
- The local protocol checks now run live Hysteria2, TUIC, AnyTLS, VMess,
  Shadowsocks 2022 and VLESS Reality peers, each of which must refuse a wrong
  credential; the Reality check confirms which key exchange was negotiated.
  The 0.4.0 compatibility assessment listed Hysteria2 and TUIC as locally
  interoperable when only WireGuard had a live peer, and now carries a dated
  correction.

### Security

- Build the network engine with Go 1.27.2 and `golang.org/x/net` v0.60.0.
  They fix the 2026-10-08 Go advisories in HTTP/2, HTTP/1, MIME header and
  TLS ECH handling that the engine's code can reach, and two `html/template`
  advisories in a package it imports without calling the affected code.
- Build with rustls 0.23.46, which fixes the 2026-10-14 rustls advisories
  RUSTSEC-2026-0346, -0347, -0348 and -0349. They concern custom session
  stores, Encrypted Client Hello, Brotli certificate compression and
  post-quantum key exchange, none of which the app's TLS clients use.

### Supply chain

- Build the app, and the release copies of XcodeGen and the Tauri CLI, with
  Xcode 27.1 (27A9275) instead of Xcode 27.0 (27A266a). Release builds accept
  only that exact Xcode.

### Known limitations

- The network Authority stays enrolled to the first installation of the app
  that asked it to start the network on this Mac, and its replay protection
  rejects a start from any other installation. The app of another macOS
  user, or of the same user once the app's engine lineage is gone from that
  user's Keychain, therefore cannot turn System Proxy, Local Proxy or Tunnel
  on, also after the Mac restarts.

## 0.4.0 - Unreleased

- Add Simplified Chinese, Traditional Chinese, English and Japanese with Settings → Appearance → Language, system-language matching, and localized native menus. Language changes preserve the active network session.

### Everyday proxy use and compatibility

- Keep native initialization and settings I/O off the macOS main thread; a slow
  Keychain or file lock no longer blocks window events or quitting. Cancelled
  initialization cannot install a late engine, and window saving uses a single
  background queue without holding the window-event lock during disk writes.
- Load saved preferences independently of the optional macOS Login Item query,
  and preserve newer user changes when that query finishes late.
- Run the local core independently of System Proxy and TUN; keep an explicit full stop.
- Import, update and select profiles while connected, validating candidates and
  restoring the previous runtime after failed replacement or catalog commit.
- Add HTTP/inline providers, rule resources, ordered fallback and session-stable
  balancing, with bounded updates and health checks.
- Add domain-aware DNS policies, encrypted bootstrap and independent node/direct
  resolvers, preserving routing intent, certificate validation and valid negative answers.
- Make port, log level, TUN MTU and explicitly scoped LAN access editable and persistent.
- Support 1024 remote nodes with bounded groups, credentials, paging and probe work.
- Add HTTP/HTTPS CONNECT and distinct certificate/SPKI pins with name/time checks.
- Add configurable global shortcuts and opt-in ordered network rules; manual Stop
  takes precedence over older automatic work.
- Restore action handlers and ordering for newly streamed connection rows; split
  dashboard, import and policy modules for maintainability.

### Network operation and imported policy

- Give SOCKS protocol negotiation its own default handshake budget while
  retaining the TCP socket timeout, explicit setup deadlines and cancellation.
  Slow successful authentication and a failed primary DNS query no longer
  consume the entire setup budget before negotiation or DNS fallback can finish.
- Revalidate the same runtime after a transient read-only status-query failure,
  without restarting the core or interrupting its connections. Identity,
  permission and cleanup failures still require their existing explicit recovery.
- Require the production libbox adapter at compilation so a signed application
  cannot silently omit its real runtime. Failed starts no longer paint active switches.
- Allow System Proxy and TUN independently or together using one engine owner.
- Take over existing system proxy settings on an explicit enable request;
  retain the original settings and restore only fields still owned by CFM.
- Reconcile a restarted background authority after registering the observer
  needed to prove the engine Off. Registration alone no longer claims Off.
- Complete macOS network authorization before starting System Proxy. Keep
  authorization waiting outside runtime deadlines, retain the Agent's own
  authorization reference, and prohibit interactive authorization during writes.
- Treat repeated revocation after quarantine as an unchanged blocked state;
  a late owner disconnect cannot crash the Authority or manufacture Off.
- Preserve supported Clash select groups and ordered process, domain, IP, port,
  network and GEOIP rules; reject unsupported policy instead of dropping it.
- Apply Global/Direct modes to actual routing, and resolve configured process
  matchers with bounded public macOS process/socket queries.
- Show saved nodes and rules while the engine is Off. Store node choices as
  separate profile-envelope preferences without invalidating vault credentials.
  Older envelopes remain byte-compatible when no choices have been saved; a
  rollback to an older binary requires restoring the pre-upgrade profile backup.
  Replacing an imported document starts with that document's default choices.

### Safety and migration

- Retire the privileged helper, external Clash-compatible cores, remote core
  installation, scripts, and PAC execution as runtime paths.
- Replace the old helper with a one-release, non-operational tombstone descriptor that can only
  stop, verify, clean, and unregister legacy state; it can never start a core.
- Keep legacy retirement in an optional maintenance entry. Startup leaves the
  existing VPN and historical data untouched and permits replacement profiles
  to be staged in a separate repository. The destructive retirement transaction
  requires explicit confirmation and native/profile checks only when that
  maintenance operation is selected.
- Start normal System Proxy and TUN requests directly through the existing
  native coordinator, without legacy Prepare or Confirm. Actual legacy runtime
  or service conflicts and unfinished cutover journals still reject the request
  with a visible error. Permission and
  credential checks remain required, and unrelated proxy settings are preserved.
- Add a release-only, signed-Host maintenance transaction that proves global
  Off, unregisters ProxyAgent before GlobalAuthority, preserves the inactive
  one-way legacy tombstone, atomically installs the fixed candidate, and then
  registers GlobalAuthority before ProxyAgent. Append-only recovery events bind
  every step to an unchanged Clash for Windows process and network projection.
  One inode-bound outer lock serializes service and bundle mutations, and
  independent fixed journals cover historical validation migrations and the
  40019→40041 and 40041→40043 GA installations without overwriting earlier
  evidence. The
  canonical allocation ledger prevents a retired validation build or its
  reserved final companion from being reused by a later source closure. The
  validation-only compatibility island can prove the already-installed 40019
  ProxyAgent schema 5 and GlobalAuthority v1.0 Off without weakening the
  current schema 6 / Authority v1.1 runtime path. A lost unregister receipt is
  recovered only after an atomically published, fsynced current-only intent;
  its distinct proof profile records the exact switch from installed-service
  absence to a current Authority v1.1 Off proof and survives interruption after
  the current Authority is registered.
- Retire notarized validation build 40026 and its unbuilt companion 40027 after
  installation admission exposed an ambient Swift/toolchain binding mismatch.
  Tool identity and actual lane execution now share one closed environment:
  the effective account selects a fixed Rust root, Python is exact-version
  pinned, Apple tools come from one validated Developer directory, and the
  Python/Rust/cargo helper/system shell executables are content-bound. New lane
  journals remain isolated until the start/end tool identities agree, and lane
  output is terminated at its fixed streaming bound. Hosted build-40000 CI may
  select only the exact SHA-pinned setup-python executable; production paths
  reject that unsigned-only input. Publication source enumeration uses fixed
  system Git with user/system configuration, unsafe local excludes, fsmonitor,
  and untracked-cache influence removed. Build 40028 and its unbuilt companion
  40029 were then retired before candidate construction because the P0
  source-gate v2 layout could not preserve retries while identifying one
  authoritative success without ambiguity or overwriting failure evidence.
  The corrected append-only source-gate contract initially selected 40030/40031.
  Policy retired 40030 unbuilt. Build 40031 then completed candidate freeze but
  was retired after its private signing attempt failed before canonical signed
  output. Build 40032 then completed candidate freeze and signed five nested
  products in one private attempt, but a split verifier path contract rejected
  the transaction root before Host signing and canonical output. Build 40032
  is also retired. Build 40033 then completed candidate freeze and signed the
  same five nested product roles, but the private helper's process-wide umask
  made `codesign` create non-distributable `0600` resource envelopes. The
  verifier rejected those bytes before Host signing or canonical output, so
  build 40033 is retired as well. Bundle-writing codesign now uses one scoped
  distribution-mode subprocess while the attempt remains private, and a
  signing failure or ambiguous signing output can no longer allocate a fresh
  timestamped signature attempt under the same frozen build. Build 40034 then
  completed candidate freeze and correctly signed the five nested roles plus
  the outer Host, but a post-sign Tombstone verifier omitted the two mandatory
  pre-sign lineage fields from its exact metadata schema. The fail-closed
  verifier rejected the private attempt before canonical output or
  notarization. Build 40034 is retired. One shared validator now re-derives the
  promoted Tombstone manifest from its frozen artifact and manifest, binds it
  to the current source and lockfile, and runs before outer Host signing as
  well as during downstream release verification. Build 40035 then completed
  candidate freeze and entered its single private signing attempt, but the
  attempt terminated during complete private signed-output verification before
  canonical output or notarization. Its durable journal does not identify a
  narrower failing substage, so build 40035 is retired without inferring one.
  Build 40036 then completed freeze, canonical signing, Apple notarization,
  stapling, and Gatekeeper verification. Publication preparation exposed a
  successful-`codesign` stderr contract mismatch and an omitted signed
  GlobalAuthority closure entry. Correcting those tracked release inputs changes
  the frozen product-input identity, so build 40036 is retired before install.
  Build 40037 then completed candidate freeze and one private signing attempt.
  The signing helper returned success and durably wrote a complete
  transformation receipt, but a later mandatory read-only replay failed before
  publish-ready or canonical output. Later replays passed without recovering
  the historical nested cause, and the frozen state machine made the recorded
  failure terminal, so build 40037 is retired before notarization. Future
  signing transactions compile the updater verifier once per operation while
  preserving every independent replay, and may resume only an explicitly
  blocked post-receipt verification of the exact private work without invoking
  the signing helper or receipt creator again.
  Build 40038 then completed candidate freeze and one private signing attempt.
  The helper returned success and produced a validly Developer ID-signed Host
  plus five nested code objects, but a mandatory public-verifier replay failed
  before the transformation receipt was written. Its journal is terminal, so
  build 40038 is retired before canonical output or notarization. New signing
  transactions arm one monotonic retry budget only after exact helper success:
  a typed operational failure closes the poisoned verifier session and replays
  the same public proof once through one fresh source-pinned session. Cleanup,
  startup, semantic, or second operational failure remains terminal; the
  helper, attempt, and receipt creator are never rerun. Build 40039 completed
  freeze and canonical signing, but its original notarization outcome remains
  unknown. Adding SOCKS5 changes the frozen product inputs, so build 40039 is
  retired with all old bytes and receipts preserved and its Apple transaction
  quarantined. Build 40040 then completed freeze and canonical signing, but
  newly published `GO-2026-6354` and `GO-2026-6355` require updating
  `golang.org/x/crypto` to `v0.56.0`. It is retired before notarization with
  its bytes, receipts and source unchanged. The module's minimum Go version
  is now `1.26.0`; Go `1.26.6`, Rust `1.97.1` and all other selected
  dependencies remain unchanged. Build 40041 then completed notarization,
  packaging and the 40019→40041 install, but GA runtime acceptance aborted
  before any mutation: the legacy cutover preflight attributed the live Clash
  for Windows network to the retired installation, while acceptance requires
  that network to be preserved. The preflight now attributes legacy absence to
  the retired installation only, and the install binds its service vocabulary
  to the observed predecessor. Build 40041 is retired after install with its
  bytes, receipts, seals and journals unchanged. Build 40042 was then frozen,
  signed and notarized, but its frozen source's own local lane reproduction
  failed on one release-tooling test that read the lane's ambient toolchain
  selection; that test is now isolated, and 40042 is retired after
  notarization with its bytes and receipts unchanged. Build 40043 then completed
  signing, notarization, packaging and the 40041→40043 install. Authenticated
  profile import exposed a native receipt that encoded the profile UUID in
  uppercase, which the strict Rust consumer rejected and misclassified as vault
  corruption. Receipt encoding and decoding now share the canonical audience
  contract, and vault corruption has a distinct typed error. Build 40043 is
  retired after install before GA runtime collection, with its original bytes,
  seals and journals retained. Build 40044 then completed signing, notarization,
  both package sets and the 40043→40044 installation. Its migration handoff
  child closed after the parent's normal exit because the Darwin process
  identity query misclassified `ESRCH`. Correcting the product code requires
  successor 40045; 40044 retains its original application, package seals,
  receipts and installation journals. No Tunnel confirmation, legacy deletion,
  GA acceptance or publication completed. Build 40045 then completed application
  notarization and the 40044→40045 install. The requested removal of mandatory
  legacy setup from normal startup, together with actual foreign System Proxy
  conflict handling, changes the application and requires successor 40046.
  Build 40045 retains its frozen app, source/legal evidence and installation
  journals without GA acceptance or publication. Build 40046 completed packages
  and installation, then exposed the missing compiled native runtime. The
  runtime and profile-display repairs require build 40047; all 40046 evidence
  remains preserved. Source and CI retries before freeze do not consume builds.
- Let a confirmed fresh installation proceed without an old proxy port that
  never existed. Preparation and recovery recheck that legacy settings,
  managed files, privileged services and network state remain absent. Upgrade
  journals retain their original runtime kind and still require the recorded
  endpoint; missing or unreadable old settings cannot select the fresh path.
- Authenticate nested release-worktree managed caches through bounded,
  descriptor-relative Git administrative control files plus an explicit
  empty-target lifecycle receipt before excluding them from the path/name-only
  secret scan. Stale Git records cannot be replayed by recreating a target
  path. Release-worktree source and generated candidate roots remain scanned,
  aliases into excluded caches fail closed, and candidate or secret bytes are
  never opened.
- Recover an explicitly authorized post-reboot device-number reassignment
  through a separate immutable cache-scope receipt. The original receipt,
  detached source, directory inodes and historical candidates remain unchanged;
  replacement directories, inconsistent remapping and partial records fail
  closed.

### Network architecture

- Add typed engine API, sing-box configuration, application coordinator, and
  Apple-network adapter crates with Off-mediated Proxy/Tunnel switching.
- Add the macOS 15+, arm64 Swift protocol, ProxyAgent, Packet Tunnel System
  Extension, and bounded public `NEPacketTunnelFlow` packet-pump foundation.
- Wire the production Rust `NativeFrameworkBridge`, source-built libbox
  factories in ProxyAgent and Packet Tunnel, and root-context Global Authority
  through exact role-scoped XPC admission. Missing identity, capability,
  ticket, profile, or readiness evidence fails closed; the old helper, a
  downloaded core, private packet-flow APIs, user App Group state, and Data
  Protection Keychain access from the System Extension are not fallbacks.
- Compact the bounded Authority journal before a prepare consumes its
  seven-record finish reserve. Compaction commits a hash-chained checkpoint to
  the next anchored generation, retains only active and previous generations,
  detects rollback, and is fault-tested at every commit and cleanup boundary.

### Configuration and interface

- Replace Clash YAML/REST/WebSocket configuration with a closed app profile
  schema that projects deterministically to native sing-box JSON.
- Add closed typed profile schemas for `direct`, `block`, SOCKS5, Shadowsocks, VMess,
  VLESS/Reality, Trojan, Hysteria2, AnyTLS, and TUIC v5, plus optional
  `route.final`. Persistent profiles contain canonical credential references
  only, including separate TUIC UUID and password references; raw credentials,
  subscriptions/remote resources, scripts, executable paths, and unknown
  fields are rejected. Runtime projection produces empty secret placeholders
  and closed native injection slots. References are immutable: retries must be
  byte-identical and secret rotation requires a new UUID and profile update.
- Add anonymous and authenticated SOCKS5 with IPv4/IPv6/domain endpoints and
  TCP/UDP policy preservation. Import `socks://`/`socks5://` links (plain or
  base64 userinfo), Clash `socks5` nodes, and sing-box SOCKS v5 nodes through one
  adapter. Username and password use separate native vault references and
  RFC 1929 byte bounds. SOCKS4/4a, SOCKS-over-TLS and UDP-over-TCP remain explicit
  unsupported errors; ordinary SOCKS5 does not encrypt transport.
- Unify local file, pasted node link, and remote subscription conversion with
  the same vault-first commit boundary. Add YAML/text file and drag-drop
  admission, strict UTF-8 decoding, and the bounded 512 KiB source limit while
  retaining the independent canonical-profile limit and local reference-only
  manual provisioning. The profile editor still edits only the closed schema.
- Add missing-only credential entry backed by an atomic shared-Keychain vault.
  Renderer and bridge buffers are redacted and zeroized, present references are
  never re-prompted, and explicit two-phase garbage collection deletes only
  revision-bound orphans after repository revalidation.
- Enforce a product-owned TLS 1.2-or-newer policy for enabled proxy TLS,
  authenticated DoH, subscription downloads, and update metadata. Normal
  negotiation prefers TLS 1.3, QUIC requires TLS 1.3, HTTP stays forbidden,
  and no retry-based protocol fallback is used. TUIC 0-RTT is explicitly
  disabled.
- Import restricted upstream sing-box node-list JSON in addition to Clash Meta
  YAML and URI bundles, extracting every inline secret into the Keychain-backed
  vault. Preserve typed VMess/VLESS packet encoding plus HTTP/H2,
  HTTPUpgrade, and V2Ray QUIC transports, including the bounded Mihomo HTTP
  method/path/Host subset; reject unknown semantics and full sing-box
  configurations. Reject V2Ray QUIC without standard enabled TLS and reject
  Vision combined with transport streams or non-XUDP packet framing.
- Make subscription refresh references stable for unchanged documents, rotate
  them only after an explicit immutable-secret conflict, and run exact
  revision-bound orphan cleanup before and after updates. A post-commit cleanup
  failure is returned as an explicit pending state instead of a false rollback.
  Validate the stored profile under the repository lock before any vault write,
  and enforce reference UUID immutability across profile audiences.
- Request `Accept-Encoding: identity`, disable reqwest automatic decompression,
  and reject non-identity response codings while retaining the streamed 512 KiB
  bound.
- Keep Global, Rule, and Direct visible while the engine is Off (disabled),
  preserve the mode switch for valid zero-group snapshots, and display an
  engine-observed Direct fallback as a read-only route rather than a selector.
- Add a private, versioned, digest-bound selected-profile record. Proxy and
  Tunnel starts require that selected profile and fail on missing or stale
  selection instead of silently using DIRECT; Off remains independently
  available.
- Separate DNS roles in both engine modes: two bounded numeric direct resolvers
  are referenced only by remote proxy endpoint `domain_resolver`
  primary/fallback fields. All ordinary DNS and route-level resolution uses one
  of two certificate-verified DoH transports explicitly detoured through the
  selected outbound; Tunnel additionally hijacks packet-flow DNS into that
  path. The pinned source patch permits one bounded retry for transport failure
  or rejected response, never on cancellation; duplicate, loopback,
  link-local, documentation, and virtual-tunnel endpoints are rejected.
- Split the Tauri composition root, platform adapters, and profile repository
  into bounded modules; remove the parallel tracked UI bundle.
- Keep the 0.3.5 dashboard: the same status bar, sidebar, nine pages, liquid-glass
  menus and dialogs, rebuilt against the 0.4.0 command surface instead of being
  replaced. Every entry point whose command is retired is gone with the row,
  button, or menu item around it — Service Mode and the privileged helper,
  starting/stopping and installing cores, the kernel benchmark, the tray-script
  and child-process runners, and the IPv6 switch. Controls the product cannot
  honour are disabled and state the backend's own reason instead of appearing to
  work: LAN exposure, bind address, engine log level, profile mixin, GeoIP
  download, and host DNS restore. Values the 0.4.0 payloads no longer carry are
  reported as unavailable rather than invented, profile mutations are offered
  only while the engine is Off, and an active data plane is claimed only after the
  engine snapshot's runtime identity, generation, digest, and readiness agree.
- Restore the controller-backed read, query, and stream commands (proxy, rule,
  provider, connection, log, DNS, and version surfaces) as a bounded command
  module. Their client is built only from the running engine's app-owned
  loopback controller, never from settings or a profile; the per-run secret is
  redacted out of every returned error, event payload, and `Debug` rendering.
  With no ready engine they fail closed with the unreachable-controller error
  instead of probing an unknown listener.
- Restore the profile-text, subscription, runtime-configuration, engine-switch,
  and shell command surfaces as four bounded command modules. Subscriptions are
  fetched over bounded HTTPS only, validated into the closed profile schema, and
  projected for both modes before they can be stored; the subscription URL lives
  inside the integrity-checked profile envelope and never appears in a profile
  listing. Subscription import converts restricted upstream sing-box
  `outbounds` JSON, Clash Meta YAML `proxies` lists, and node-URI bundles
  (`ss://`, `vmess://`, `vless://` including Reality,
  `trojan://`, `hysteria2://`, `anytls://`, `tuic://`) into that schema at the
  boundary with bounded, alias-rejecting parsers; extracted secrets go to the
  credential vault, never into the stored profile, and import errors identify
  positions and keys instead of echoing document content. Hysteria2/TUIC QUIC
  TLS rejects uTLS and Reality, while AnyTLS retains the standard TLS options.
  The subscription request advertises a
  Clash Meta client so panels serve the modern protocol set. Requests the
  schema cannot honour — unsupported proxy types, disabled certificate
  verification, plugins, chaining, port hopping — fail the import instead of
  being dropped. The runtime-configuration preview redacts the app-owned
  controller secret and fails closed if it survives redaction.
- Express the System Proxy and TUN switches as engine-mode transitions through
  the single Authority-mediated transition path, so neither switch can write a
  system proxy, a DNS server, a route, or a network preference, and neither can
  stop the other mode's data plane. Switches that the projection cannot honour
  (LAN exposure, non-loopback bind address, engine log level, profile mixin) and
  requests to write host DNS or fetch a GeoIP database now fail closed with an
  explicit reason instead of being accepted and ignored. Legacy on-disk Clash
  for Windows profiles are reported, never bulk-converted; their subscriptions
  are re-imported from the live URL instead.
- Restore tray proxy-group switching, window, deep-link, and diagnostics
  helpers. Tray labels and menu ids are bounded and generated, so a controller
  response cannot inject a menu entry, and diagnostics reads
  SystemConfiguration only: the fields the retired `networksetup`, `scutil`, and
  `route` invocations supplied are reported as explicitly unavailable.

### Supply chain and release status

- Move the workspace to GPL-3.0-or-later and pin the arm64 macOS 15 release
  toolchain and source-built libbox inputs.
- Separate the release Mac's Rust SDK from the user's extensible rustup SDK
  with explicit `CFW_RELEASE_RUST_TOOLCHAIN=private`; existing CI retains the
  `global` selection. Both use the same exact five-component v2 surface and
  original digest. SDK preparation occurs before environment consumption,
  with no automatic installation or fallback. Frozen 40043 launchers and
  historical evidence remain unchanged.
- Upgrade the pinned sing-box/libbox source from v1.13.14 to v1.13.15 and
  regenerate all four downstream patches and source digests while retaining
  the upstream DNS-cancellation, UDP-ownership, rule-set descriptor, and
  QUIC/HTTP-upgrade lifecycle fixes.
- Refresh the pinned libbox `golang.org/x/*` closure after `GO-2026-6179` and
  `GO-2026-6180` were reported against `x/mod`. The exact tested closure uses
  `x/mod v0.40.0` with its required `x/crypto`, `x/net`, `x/sync`, `x/sys`,
  `x/term`, `x/text`, and `x/tools` updates; the sealed module cache and
  XCFramework are rebuilt from that closure without a vulnerability ignore.
- Add structured mixed-listener and controller bind-conflict reporting so the
  application can retry only after cleanup and a proven global Off state.
- Build libbox with `with_clash_api`. The patched tree enables the clash API
  whenever a platform log writer is installed and the daemon always installs
  one, so the previous artifact failed every engine start in the stub
  constructor. The pinned tag list is now itself a verified build input: the
  pinned-input gate fails closed when a tag the engine start path requires is
  missing.
- Seal Tauri CLI's complete offline Cargo registry before and after compilation
  while excluding only three validated Cargo runtime tracking/lock files from
  the private snapshot. The exact normalization helper is digest-bound into the
  build-input and final toolchain manifests, and fetch/install warnings block
  the bootstrap.
- Add fail-closed release documentation for nested signing, provisioning,
  notarization, SBOM/license evidence, real packet evidence, weak-network
  recovery, resource limits, and physical-device testing.
- Upgrade physical evidence to aggregate schema v5, receipt schema v3, proof
  schema v3, and trust-policy schema v3. The signed policy digest now binds the
  exact single-machine profile, preventing old receipts from being relabelled
  under the new aggregate marker. The only accepted collector signature
  is PS256 with a source-pinned RSA-PSS-3072 Cloud KMS HSM key version; every
  harness report and receipt binds that identity and the recomputed final
  artifact-hash manifest. Final-candidate schema v3 derives the binding from the
  reopened aggregate and rejects the former caller-only evidence declaration.
  The two fixed clean-OS runs now share one automatically observed physical-
  machine identity, use distinct sealed boot-environment digests, and retain
  independent nonces, receipts, reports, and raw archives. The blocking soak is
  an operator-observed three-hour interval with no reported crash per OS for
  this limited internal distribution; it is not a remote-liveness or public-GA
  endurance claim.
- Build XcodeGen from checksum-bound source with a digest-pinned
  installed-resource patch, isolated resolved-only SwiftPM state, a real project
  generation probe, debug-path stripping, and a complete tree-v2 manifest.
- Replace the generic updater runtime with a project-owned bounded metadata
  check and one-use authorization that revalidates the exact canonical GitHub
  identity before the release page is opened and before a download starts. The
  official DMG release page stays available from About.
- Install a presented release from About when the application runs from
  `/Applications` and is owned by the user. The archive is downloaded within
  fixed bounds and kept only if the complete stream matches the release
  signature for that exact archive; the extracted bundle must be this product,
  the announced version, a strictly newer build and signed by the release
  Developer ID. The core keeps running until Install and Relaunch is chosen.
  The dashboard then stops the core and exits once a separate installer
  process of the same executable holds the installation; that process
  unregisters the `SMAppService` agent and daemon through the existing
  maintenance modes, exchanges the bundles with
  one atomic rename and starts the new application, which registers its own
  services; a start counts only once a new dashboard is still running two
  seconds later. A failure before the exchange leaves the installed
  application as it was, starts it again and is reported on the next launch;
  the reviewed outcome, failures and one bounded line of the extractor's or
  `codesign`'s own output go to the `update.json` diagnostic journal. A
  release whose download failed authentication is not offered again in the
  same run. The release gate `validate_updater_archive.py` applies the same
  archive rules as the installer, including directories their owner can
  fully use and symbolic links that resolve inside the bundle.
- Rotate the updater artifact trust root for 0.4.0 after the 0.3.5 private key
  became unavailable. Existing 0.3.5 installations cannot authenticate the
  new release archive and must install 0.4.0 from its signed, notarized DMG;
  there is no unsigned or alternate-key fallback. The replacement public key
  is embedded in 0.4.0 and its private half remains outside the repository.
- Keep the `SMAppService` maintenance transaction out of the dashboard and
  renderer: only the windowless installer process changes a registration, and
  only after the dashboard that started it has exited. The dashboard itself
  only reads the registration state, through the read-only status mode,
  before it downloads and before it stops the core. Metadata or a browser
  handoff is never reported as installation.
- Release remains blocked until installed-identity proof for shared-Keychain
  provisioning and authenticated in-memory Tunnel injection, physical packet
  capture of the pinned resolver-failover behavior, exact Developer ID and
  provisioning, signed physical-device data-plane and recovery tests, and the
  complete legal/publication evidence set have passed.

## 0.3.5 — 2026-07-21

Updater download progress UI (fixes “stuck on Checking…” after Download & Install).

### Updater
- Separate phases: checking / downloading / installing (no longer misuse Checking for downloads)
- Live percent + progress bar via `cfw://update-progress`
- Ignore `update-available` events while a download is in flight
- Handle “no update available” install result instead of leaving the dialog busy forever


## 0.3.4 — 2026-07-21

Quieter live streams + connections/log Diagnostics fixes (so Check for Update from 0.3.3 can pick this up).

### Diagnostics
- clash-rs `/connections` ports accept **int or string** (stops `invalid type: integer` spam)
- Logs level filter: event delegation + stream-only patch so ALL/INFO/WARNING clicks are not eaten by full re-renders
- Proxy delay **Pending** styled on `cfw-node-card`; in-flight tests keep Pending across snapshot refreshes

### Live streams (WARNING noise)
- Transient controller disconnects (`Connection reset`, `error sending request`, WS protocol reset) reconnect **quietly** — no Diagnostics WARNING spam when TUN flaps `en0`
- Clean WS close / log-level restart no longer logged as errors
- Core `[TUN] default interface changed …` remapped to **INFO** (expected mihomo monitor noise)

### Updater
- Pack `app.tar.gz` with `COPYFILE_DISABLE=1` and reject AppleDouble `._*` entries (fixes `failed to unpack ._Clash for Mac.app`)

## 0.3.3 — 2026-07-21

TUN truthfulness + product About / update feedback + Proxies/profile recovery.

### TUN (fixed)
- Switch reflects **live handoff** (`tun.enable` + managed root core), not a stale disk flag
- Fresh launch defaults to **Off** unless Service Mode actually owns a TUN-capable core
- Service Mode always spawns **mihomo** for TUN (clash-rs controller-ready ≠ working utun)
- Handoff readiness uses **controller API + netstat** — unprivileged `lsof` cannot see root listeners
- Failed handoff scrub `cache.db` (root-owned) and wait for ports before restarting in-process core
- Helper `serve` processes an existing control session **immediately** (no 5s first-wait race)
- After TUN up: sync persisted **Rule/Global** mode; auto-escape **Global+DIRECT** blackhole (looked like “TUN broken”)
- Heartbeat 10s / stale 90s to reduce helper tearing down a live TUN session
- System Proxy toggles **never** mutate `tun_mode`; UI re-syncs TUN after proxy changes

### Proxies / Profiles
- Entering Proxies, TUN toggle, settings-changed, and profile switch all **re-fetch controller snapshot**
- Empty mode chrome hidden when controller has no groups; clearer empty copy
- Removed meaningless Profiles hover 4-icon bar (use card click + right-click menu)
- Profile switch rollback re-applies previous profile; `controller_snapshot` no longer fails wholly when connections lag
- `set_proxy_mode` persists `runtime_mode`; hot-reload failures are no longer silent success

### About / Check for Update
- App menu **About Clash for Mac** and **Check for Update…** open the native product card

## 0.3.2 — 2026-07-21

Update UX + measured clash-rs vs mihomo answers on Apple Silicon.

### Updates
- macOS app menu: **Check for Update…** under About Clash for Mac
- Startup silent check; General header shows **→ vX.Y.Z** when a newer release exists
- Confirm → download/install via `tauri-plugin-updater` (GitHub `latest.json`)

### Measured kernel compare (not docs-only)
- `scripts/kernel_compare.py` runs clash-rs and mihomo on high localhost ports
- Ships `resources/benchmarks/kernel-compare-latest.json` with cold-start, controller API, delay, and weak-timeout burst metrics
- General **Core Bench** row + Feedback panel show the measured speedup / reliability deltas
- This host’s run: **~1.27×** faster cold start & controller API vs mihomo; weak-net / delay success tied at 100% — **not** a CFW 「3×」 claim

## 0.3.1 — 2026-07-21

Apple Silicon–only hardening with a Rust core default. Version stays **0.3.1**.

### What is stronger than CFW / prior builds (verifiable)
- **Default core: clash-rs (Rust)** on arm64; mihomo kept only as automatic fallback
- **Tauri 2 native shell** (not Electron) — smaller process model than CFW’s Electron
- **Apple Silicon only** — no Intel / Universal Binary tax
- Typed sysproxy / DNS / Login Item / helper paths from earlier 0.2–0.3 work remain

### Explicit product decisions (not unfinished “todos”)
- **UI:** Tauri + WebKit (`ui/`) is the product UI. React is **not** stronger than Tauri and is **not** a migration target.
- **TUN:** SMAppService privileged helper is the **production** path. Network Extension is research-only, not shipped.
- **App Sandbox:** **Rejected** for the main app while root helper TUN is required (Sandbox and root helper conflict).
- **「3× CFW」:** Not advertised. Perf CI records metrics only (`claim_3x_cfw: false`) until a same-machine CFW baseline exists.

### Platform
- Docs/CI refuse `x86_64` / lipo (`scripts/assert_apple_silicon.sh`)
- Sparkle remains cancelled (`tauri-plugin-updater` since 0.2.0)

### Core
- `CoreKind` default = `clash_rs`
- Pinned clash-rs **v0.10.7** aarch64 (checksum-verified)
- `--compatibility` is opt-in via `CFW_CLASH_RS_COMPAT` (avoids first-boot GeoIP stall)
- Mihomo fallback on missing binary / start / controller readiness failure

## 0.3.0 — 2026-07-21

Delay-test correctness + TUN stability for Apple Silicon.

### Proxies / delay test
- Failed and timed-out probes show **Timeout** (no more **N/A**)
- After one full round, every tested node has a final state (no leftover **Pending**)
- Adaptive concurrency (`hardwareConcurrency`, clamped 4–16; drops to 2 when backgrounded)
- Visible nodes probed first; incremental delay label patching (no full-page flash per chunk)
- Cancel on group switch / leave Proxies / second click
- Network default-route changes mark delay badges stale

### TUN
- Launch reconcile: if `tun_mode` + Service Mode Enabled → full root handoff (not a half start)
- TUN owns core → config changes force helper respawn (hot reload skipped for utun/routes)
- Safer defaults: `stack: mixed`, `strict-route: true`, DNS hijack `any:53` + `[::]:53`
- TUN settings Save always re-applies runtime config when TUN is on

### Stack
- Continues 0.2.0 platform path (SCPreferences proxy/DNS, Login Item, updater)

### Not included in 0.3.0 (do not treat as shipped)
- Network Extension / App Sandbox / React UI migration
- mihomo rewrite or clash-rs default cutover *(cutover landed in 0.3.1)*
- Proven 「3× CFW」 CI gates
- Universal Binary (permanently rejected; Apple Silicon only)
- Sparkle (superseded by tauri-plugin-updater)

## 0.2.0 — 2026-07-21

Apple Silicon performance and platform hardening release (P0–P2).

### P0
- ControllerClient process-wide singleton / reqwest connection pool reuse
- cfw-helper control-session supervision is FSEvents/`notify` event-driven (5s heartbeat fallback; no fixed 500ms poll)

### P1
- Connections page incremental DOM patching (no full-page `innerHTML` on every WS tick)
- Silent Start uses `ActivationPolicy::Accessory` + Dock hide; tray Show restores Regular + Dock
- Start at Login uses `SMAppService::mainAppService` Login Item (migrates off user LaunchAgent)

### P2
- DNS set/restore via SCPreferences with `networksetup` fallback
- `tauri-plugin-updater` + GitHub Releases `latest.json` (arm64)

### Stack (carried from Unreleased)
- Rust **1.97.1**; YAML via noyalib `compat-serde-yaml`; reqwest **0.13**; Tauri **2.11.5**
- System Proxy SCPreferences path; UI `ui/src/` + esbuild

## 0.1.0 — 2026-07-20

### Beta release candidate

- Apple Silicon–only Clash for Mac (Tauri 2) rebuild of CFW 0.20.39 core daily path
- Bundled mihomo core provisioning + CoreManager start/stop
- Profiles: remote URL import, local/text import, drag-drop, update scheduler, apply, edit, QR
- Proxies / Providers / Rules / Connections / Logs wired to live controller (no offline fake rows)
- System Proxy with network-service snapshot restore + editable bypass list
- Service Mode via SMAppService + privileged helper for TUN (requires Developer ID + Login Items approval)
- Tray menu + `clash://` deep links; optional tray latency tooltip
- Default `profile.store-selected`; Logs Copy + Open Folder
- Developer ID signed, notarized, and stapled (DMG + app)
- Release gate documented in `RELEASE.md`
