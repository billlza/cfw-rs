# General page

The General page presents one authoritative engine state and two mutually
exclusive controls: System Proxy and Tunnel. A requested mode is not displayed
as Active until observed runtime owner, generation, config digest, readiness,
and the relevant macOS status all match.

Green switches represent observed activity. Failed requests and requests waiting
for approval stay unchecked and have separate retry and cancellation actions.

If macOS asks for permission to run a background service, General names the
service and pauses automatic retries. Choose **Open System Settings**, allow
Clash for Mac under **General → Login Items & Extensions**, then return and
choose **Recover background services**. Recovery checks that the network is
Off. Turn on your preferred mode when ready.
The exclusive mode model is a known CFW compatibility gap, documented in the
[compatibility audit](../cfw-compatibility-audit.md).

The legacy Service Mode row is a temporary cleanup-only migration affordance.
It can unregister the retired helper and report an exact cleanup failure; it
cannot install, approve, or start the old root data plane.

Application launch never activates this cleanup path. Older CFM maintenance is
an explicit Settings action. Normal networking is independent of an untouched
legacy installation; unfinished maintenance transactions still require their
own recovery. Profiles are stored in a directory legacy cleanup never targets.
Explicit maintenance requires a selected replacement and native preflight
before destructive retirement; renderer state alone cannot authorize cleanup.

Legacy System Proxy and DNS cleanup may require explicit review. The migration
does not assume that a historical snapshot still owns the current macOS
setting, and it does not overwrite a later user or administrator change. An
existing enabled system proxy is a separate activation conflict, with its own
error; it is not a malformed profile and is not evidence that every other
startup failure was caused by the old app.

Network-path changes mark observations stale and trigger coordinator recovery.
They are not treated as UI-only refresh events. Loading, approval, failure,
awaiting confirmation, cleaning, manual cleanup required, and Off remain
distinct user-visible states.

On macOS, the network settings form displays the native TUN MTU range,
1280–1500. An older saved value above that range, up to 9000, remains visible
so it can be corrected; it is never silently clamped. A TUN start with such a
value is rejected before stopping the current proxy. Stopping and proxy-only
operation remain available. Network settings saved with a value outside
1280–9000 cannot be read at all; see Settings › Settings files that cannot be
read.

When an engine cannot be closed, after a failed start or at a stop, the app
reports that global cleanup could not be proven. So does a close still
unfinished 2 seconds into a stop, and an interrupted start still inside the
engine 5.5 seconds after its deadline. The ProxyAgent or the tunnel extension
then ends itself, so macOS releases the ports and connections the engine still
held. The ProxyAgent first restores the system proxy settings it changed, and
it waits until it has run 11 seconds, so macOS can start it again at once. If
it cannot restore them, it keeps running and tries again whenever you approve
the macOS password prompt that turning System Proxy off, quitting the app and
Recover background services show; after the Mac restarts, quitting the app
shows that prompt to restore them. The tunnel extension ends once macOS has
stopped the tunnel, or 2 seconds after its report when macOS does not.
Neither System Proxy nor Tunnel
can be turned on again until the network is proven Off. After a stop that
could not prove it, the selected profile and the network settings stay as they
are until then, as the engine may still run them: selecting another profile,
updating, editing or refreshing the providers of the selected one, importing a
profile to use it, and saving network settings are refused with the reason.
Once the ProxyAgent or
the extension has ended, turning the mode off proves it, without restarting the
Mac. Until the network Authority restarts, as it does when the Mac restarts,
only the app of the user who turned System Proxy on, signed in at the console,
can prove its settings restored. After such a restart another user's app can
prove the network Off, but it still cannot turn the network on, as the next
paragraph explains, and settings the first user's System Proxy left can still
point at its closed port until that user approves the prompt again, or an
administrator clears them.

The network Authority keeps the Mac's original installation identity and replay
history. From 0.5.1 build 51006, if changing macOS accounts or losing the local
Keychain installation identity prevents a connection, turn the engine Off and
open **Settings → Installation identity → Recover and restart**. macOS asks
for device-owner authentication. Recovery is available only to the current
console account after the app proves both native owners and the Authority Off.
The app restores this account's installation lineage and restarts before it
can connect. It does not restore lost profile passwords or modify another
account's Keychain. Returning to an account whose lineage is behind the Mac's
replay history may require this explicit recovery again.

Cancellation leaves the existing identity in use. A failed or uncertain
Keychain write shows its error and requires an app restart to reload the
actual stored identity before any connection can start. A damaged Authority
journal, an unproven stop, or another user's live connection cannot be cleared
through this recovery action.

Turning System Proxy off gives macOS its proxy settings back before the engine
stops. If macOS does not take them, System Proxy keeps running and the switch
can be turned off again, instead of the Mac pointing at a port nothing listens
on. A stop the system forces, at a user switch or sign-out, and the clean-up
after a failed start still stop the engine even when the settings cannot be
restored.

A profile check answers within 3.5 seconds, and a latency test within 3.5
seconds beyond its timeout; one that takes longer fails, asking to be retried,
and keeps failing on a Mac where that profile always takes that long. A check
or latency test still running 30 seconds later counts as hung: the ProxyAgent
then refuses checks, latency tests and starts, asking for a retry, keeps a
running System Proxy until it is turned off, and then ends, and macOS starts a
fresh one.

The GeoIP Database row lists the selected profile's GEOIP countries and, when
Settings › Engine › Mainland China direct is on, names that switch first.
Before the runtime settings are first read, and after a reload of them fails,
the switch's state is unknown: the row then lists only the countries, or says
unavailable when there are none, instead of reporting that no country rules
exist. While the selected profile's saved policy is loading or cannot be read,
its countries are unknown: the row names only the switch when it is known to be
on, and otherwise says unavailable.

The Allow LAN and IPv6 DNS rows follow the same rule. While the runtime
settings are not known, their switches are off and disabled with the reason,
the bind address and the IPv6 DNS state beside them say unavailable, and the
Allow LAN row leaves out how far the proxy is shared. The window of a legacy
maintenance session only keeps settings that were read from being changed, so
there the rows still show them.
