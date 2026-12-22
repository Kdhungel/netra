"""Lesson content for Learn mode.

Each lesson maps to one tool and follows the same shape so the UI can render
them uniformly and the AI tutor can offer a deeper dive. Written to refresh the
reader on *why* each technique works, how it is detected, and how it is
defended against — the parts that matter in real engagements and interviews.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Lesson:
    key: str
    title: str
    layer: str  # OSI context
    what: str
    how: str
    detect: str
    defend: str
    today: str  # how relevant it still is in a modern (HTTPS/switched) network


LESSONS: dict[str, Lesson] = {
    "scanner": Lesson(
        key="scanner",
        title="ARP Network Scanning",
        layer="Layer 2 (Data Link) — ARP",
        what=(
            "Discovery. You broadcast an ARP 'who has IP x.x.x.x?' for every "
            "address in a range; every live host answers with its MAC. The "
            "replies are your map of the local network."
        ),
        how=(
            "ARP has no authentication: any host must answer who-has requests "
            "for its own IP. Sending one request per address and collecting "
            "replies enumerates hosts faster and more quietly than ICMP ping "
            "sweeps, which are often firewalled."
        ),
        detect=(
            "A burst of ARP requests covering a whole subnet from one MAC is a "
            "strong scan signal. IDS (e.g. arpwatch, Zeek) and managed switches "
            "flag it."
        ),
        defend=(
            "You cannot really stop discovery on a shared segment, but you can "
            "segment networks (VLANs), monitor for sweeps, and ensure that "
            "knowing a host exists does not help an attacker (patching, least "
            "privilege)."
        ),
        today=(
            "Still universally used — it is step one of almost every internal "
            "assessment and the input to the ARP spoofer below."
        ),
    ),
    "sniffer": Lesson(
        key="sniffer",
        title="HTTP Packet Sniffing",
        layer="Layer 7 (Application) over captured frames",
        what=(
            "Passive interception. Once traffic reaches your NIC, you read "
            "HTTP requests and pull out URLs and any clear-text form fields "
            "like usernames and passwords."
        ),
        how=(
            "Put the interface in promiscuous mode (or be MITM via ARP spoof), "
            "then parse frames for HTTP. Plain HTTP carries credentials in the "
            "body with no encryption, so they appear verbatim."
        ),
        detect=(
            "Pure sniffing is passive and hard to detect directly; detection "
            "focuses on the MITM that enables it (ARP anomalies) and on NICs in "
            "promiscuous mode."
        ),
        defend=(
            "HTTPS everywhere, HSTS, and VPNs. With TLS the sniffer still sees "
            "packets but only encrypted bytes — exactly the point this tool "
            "teaches."
        ),
        today=(
            "Against HTTP: devastating. Against a modern HTTPS site: you get "
            "SNI/hostnames at most. A great hands-on proof of why TLS matters."
        ),
    ),
    "arp_spoof": Lesson(
        key="arp_spoof",
        title="ARP Spoofing (MITM)",
        layer="Layer 2 (Data Link) — ARP cache poisoning",
        what=(
            "Active man-in-the-middle. You lie to the victim ('I am the "
            "gateway') and to the gateway ('I am the victim') so all their "
            "traffic flows through you."
        ),
        how=(
            "ARP accepts unsolicited replies and overwrites cache entries. "
            "Sending forged ARP responses repeatedly keeps both caches pointed "
            "at your MAC. Enabling IP forwarding lets traffic pass through so "
            "the victim notices nothing."
        ),
        detect=(
            "Two IPs mapping to one MAC, frequent ARP replies, or a gateway MAC "
            "that suddenly changes. arpwatch and switch DAI catch this."
        ),
        defend=(
            "Dynamic ARP Inspection (DAI) with DHCP snooping on managed "
            "switches, static ARP for critical hosts, and end-to-end "
            "encryption so being in the middle yields nothing useful."
        ),
        today=(
            "Still works on most flat L2 networks and open Wi-Fi. It is the "
            "engine under the sniffer, DNS spoofer, injector and interceptor."
        ),
    ),
    "dns_spoof": Lesson(
        key="dns_spoof",
        title="DNS Spoofing",
        layer="Layer 7 (Application) — DNS",
        what=(
            "Answer forgery. While in the middle, you rewrite the DNS response "
            "for a chosen domain so the victim resolves it to your IP — e.g. a "
            "cloned login page."
        ),
        how=(
            "DNS over UDP/53 is unauthenticated. You intercept the response via "
            "netfilter/NFQUEUE, swap the answer record, then let scapy "
            "recompute lengths and checksums before forwarding it."
        ),
        detect=(
            "Mismatched or impossibly fast DNS answers, answers from the wrong "
            "resolver, or DNSSEC validation failures."
        ),
        defend=(
            "DNSSEC, DNS-over-HTTPS / DNS-over-TLS, and pinning trusted "
            "resolvers instead of whatever the local network hands out."
        ),
        today=(
            "Classic UDP DNS spoofing is increasingly blunted by DoH/DoT and "
            "HSTS, but plenty of devices still use plain DNS on untrusted nets."
        ),
    ),
    "code_injector": Lesson(
        key="code_injector",
        title="HTTP Code Injection",
        layer="Layer 7 (Application) — HTTP body rewriting",
        what=(
            "Content tampering. You edit HTTP responses on the wire to insert "
            "your own HTML/JS (for example a keylogger or a BeEF hook) before "
            "the page reaches the browser."
        ),
        how=(
            "Strip Accept-Encoding so the server replies uncompressed, insert "
            "code before </body>, and correct Content-Length so the browser "
            "accepts the modified page."
        ),
        detect=(
            "Hard for the user to see directly; integrity checks (SRI) and "
            "CSP violation reports surface injected or altered resources."
        ),
        defend=(
            "HTTPS + HSTS (you cannot edit what you cannot read), Content "
            "Security Policy, and Subresource Integrity on scripts."
        ),
        today=(
            "Only against clear-text HTTP. On HTTPS the bytes are opaque, so "
            "injection fails — the lesson writes itself."
        ),
    ),
    "file_interceptor": Lesson(
        key="file_interceptor",
        title="File Interception / Download Replacement",
        layer="Layer 7 (Application) — HTTP redirect injection",
        what=(
            "Supply-style tampering. When the victim downloads a file type you "
            "watch for, you replace the server's response with a 301 redirect "
            "to a file you control."
        ),
        how=(
            "Track the ACK of the matching HTTP request, then rewrite the "
            "corresponding response into an HTTP 301 pointing at your payload "
            "URL."
        ),
        detect=(
            "Unexpected redirects, a download whose hash/signature does not "
            "match the vendor's published value."
        ),
        defend=(
            "HTTPS downloads, code signing, and verifying checksums/signatures "
            "before running anything."
        ),
        today=(
            "Blocked by HTTPS downloads and signature checks, but a sharp "
            "reminder of why 'download over HTTP and run it' is dangerous."
        ),
    ),
}
