"""DEATH-HUB slash commands. Public-source, defensive and privacy-respecting tools."""
import re
import ipaddress
from urllib.parse import urlparse
import discord
from discord import app_commands

COMMANDS = [
("scamcheck","Check a message for common scam warning signs."),
("phishingcheck","Review a suspicious message for phishing indicators."),
("messagecheck","Review a message for suspicious wording."),
("emailcheck","Review email text for common warning signs."),
("smscheck","Review an SMS for common warning signs."),
("scamreport","Create a structured scam report template."),
("fraudpatterns","Explain common fraud patterns."),
("impersonationcheck","Review possible brand impersonation indicators."),
("fakegiveaway","Check a giveaway description for red flags."),
("paymentcheck","Review a payment request for warning signs."),
("urlscan","Inspect the structure of a URL."),
("domaininfo","Explain what can be learned from a domain name."),
("domainrisk","Review basic domain risk indicators."),
("dnslookup","Explain how to check public DNS records."),
("sslcheck","Explain website certificate checks."),
("headerscan","Explain website security-header checks."),
("redirectcheck","Review a URL for visible redirect indicators."),
("websitecheck","Provide a website safety checklist."),
("fakewebsite","Review possible fake-website indicators."),
("subdomaincheck","Explain safe, public subdomain research."),
("ipinfo","Validate an IP address and explain public registration data."),
("ipreputation","Explain how to check an IP reputation safely."),
("dnsrecords","Explain common DNS record types."),
("mxlookup","Explain mail-exchange records."),
("txtlookup","Explain TXT records."),
("nameservers","Explain domain nameserver records."),
("whois","Explain public domain registration lookup."),
("asnlookup","Explain autonomous system number lookups."),
("geolocation","Explain limitations of IP geolocation."),
("networkinfo","Explain basic public network information."),
("threatfeed","List reputable public threat-intelligence feeds."),
("ioclookup","Explain checking indicators of compromise."),
("malwareinfo","Provide defensive malware education."),
("hashcheck","Validate a file hash format."),
("cvecheck","Explain how to look up a CVE identifier."),
("vulnerabilityinfo","Explain vulnerability advisories."),
("securityscore","Provide a basic defensive security checklist."),
("breachresources","Point to reputable breach-notification resources."),
("threatmap","Explain public threat-map limitations."),
("securitynews","Suggest reputable cybersecurity news sources."),
("companylookup","Explain public company verification."),
("businessverify","Provide a business legitimacy checklist."),
("brandcheck","Review brand-verification warning signs."),
("brandmonitor","Suggest lawful brand-impersonation monitoring."),
("sourcecheck","Assess source credibility."),
("newssearch","Provide a framework for checking news claims."),
("publicrecords","Explain lawful public-record research boundaries."),
("factcheck","Provide a fact-checking workflow."),
("domainhistory","Explain public domain-history sources."),
("techstack","Explain passive website technology identification."),
("casecreate","Create a private case-note template."),
("caseview","Explain how to structure a case record."),
("caselist","Explain safe case organisation."),
("caseclose","Provide a case-closure checklist."),
("caseupdate","Create a case update template."),
("evidenceadd","Create an evidence-entry template."),
("evidencelist","Explain evidence indexing."),
("timeline","Create an investigation timeline template."),
("exportreport","Create a report outline."),
("intelbrief","Create an intelligence-brief template."),
("reportscam","Create a scam report template."),
("reportphishing","Create a phishing report template."),
("reportwebsite","Create a suspicious website report template."),
("reportimpersonation","Create an impersonation report template."),
("reportstatus","Explain how to track a report reference."),
("scamdatabase","Suggest reputable scam-reporting databases."),
("knownscams","Explain how to verify current scam warnings."),
("fraudalerts","Suggest official fraud-alert sources."),
("warninglookup","Explain how to verify a warning."),
("safetycheck","Give a personal online-safety checklist."),
("socialverify","Explain how to verify official social accounts."),
("officiallinks","Explain how to find an organisation's official links."),
("companynews","Explain how to verify company announcements."),
("domaincompare","Compare domain-name spelling patterns."),
("urlcompare","Compare URL hostnames and paths."),
("fileidentify","Explain safe file identification."),
("filehash","Explain file hashing for defensive analysis."),
("metadatahelp","Explain privacy-conscious metadata handling."),
("citationcheck","Provide a source-citation checklist."),
("researchreport","Create a public-source research report outline."),
("watchlist","Explain a privacy-respecting watchlist."),
("watchadd","Create a watchlist entry template."),
("watchremove","Explain watchlist removal."),
("watchlistview","Create a watchlist summary template."),
("alertcreate","Create a security-alert template."),
("alertlist","Explain alert organisation."),
("alertdelete","Explain alert removal."),
("threatalerts","Suggest official threat-alert sources."),
("domainalerts","Explain domain-change alerting."),
("securitydigest","Create a cybersecurity digest outline."),
("help","Show how to use DEATH-HUB."),
("commands","List DEATH-HUB commands."),
("about","About DEATH-HUB."),
("status","Show bot status."),
("ping","Check bot latency."),
("uptime","Show process uptime information."),
("privacy","Explain DEATH-HUB privacy principles."),
("settings","Explain available bot settings."),
("feedback","Provide a feedback template."),
("version","Show DEATH-HUB version."),
]

SCAM_TERMS = ("urgent", "verify your account", "send payment", "gift card",
              "crypto", "one-time password", "otp", "password", "click here",
              "limited time", "prize", "investment guaranteed", "bank details")
HASH_RE = re.compile(r"^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}|[A-Fa-f0-9]{128})$")

def analyse(name: str, query: str) -> str:
    q = (query or "").strip()
    if name in {"scamcheck", "phishingcheck", "messagecheck", "emailcheck", "smscheck",
                "fakegiveaway", "paymentcheck", "impersonationcheck"}:
        if not q:
            return "Paste the message or payment request (remove personal details first)."
        hits = [term for term in SCAM_TERMS if term in q.lower()]
        lines = ["**Initial warning-sign review**", "This is a heuristic check, not proof that a message is fraudulent."]
        if hits:
            lines.append("Potential warning signs: " + ", ".join(f"`{x}`" for x in hits[:8]))
        else:
            lines.append("No listed keyword warning signs were detected. That does **not** prove the message is safe.")
        lines += ["Never share passwords, one-time codes, or banking PINs.",
                  "Verify requests through the organisation's official app or independently found contact details."]
        return "\n".join(lines)
    if name in {"urlscan", "urlcompare", "domaincompare", "domainrisk", "websitecheck", "fakewebsite", "redirectcheck"}:
        if not q:
            return "Provide a URL to inspect. Do not open suspicious links to test them."
        candidate = q if "://" in q else "https://" + q
        p = urlparse(candidate)
        if not p.hostname:
            return "I couldn't recognise a valid hostname. Try a complete domain such as `example.com`."
        flags = []
        if p.scheme != "https": flags.append("The URL does not use HTTPS.")
        if p.username or p.password: flags.append("The URL contains user-info fields before the hostname.")
        if p.hostname.startswith("xn--") or ".xn--" in p.hostname: flags.append("The hostname contains an internationalised/punycode label.")
        if len(p.hostname) > 55: flags.append("The hostname is unusually long.")
        return "**URL structure review**\nHost: `" + p.hostname + "`\n" + ("\n".join("• "+f for f in flags) if flags else "No obvious structural red flags detected.") + "\n\nThis does not establish reputation or safety. Check the URL with a reputable security service before visiting."
    if name in {"ipinfo", "ipreputation"}:
        try:
            ip = ipaddress.ip_address(q)
            return f"Valid IP address: `{ip}`\nVersion: IPv{ip.version}\nGlobal-routability flag: `{ip.is_global}`\nThis local validation does not identify a person or establish who controls the address."
        except ValueError:
            return "Enter a valid IPv4 or IPv6 address."
    if name in {"hashcheck", "filehash"}:
        return ("Recognised hash format: " + ("yes" if HASH_RE.fullmatch(q) else "no") +
                "\nAccepted lengths: MD5 (32), SHA-1 (40), SHA-256 (64), SHA-512 (128) hexadecimal characters.\nA hash alone does not prove a file is safe.")
    if name == "cvecheck":
        return "Use the official CVE database at https://www.cve.org/ and the NVD at https://nvd.nist.gov/. Provide an identifier such as `CVE-2024-12345` to look it up."
    if name in {"threatfeed","ioclookup","malwareinfo","vulnerabilityinfo","securitynews","breachresources","fraudalerts","threatalerts","scamdatabase","officiallinks"}:
        return ("Use trusted sources and verify publication dates:\n"
                "• CISA: https://www.cisa.gov/known-exploited-vulnerabilities-catalog\n"
                "• NIST NVD: https://nvd.nist.gov/\n"
                "• CERT/CC: https://www.kb.cert.org/\n"
                "• Have I Been Pwned: https://haveibeenpwned.com/\n"
                "• South African SAFPS: https://www.safps.org.za/\n"
                "Do not upload private data or download unknown files.")
    if name == "ping":
        return "Pong! Gateway latency: " + str(round(bot_latency(), 1)) + " ms."
    if name == "status":
        return "DEATH-HUB is online and responding."
    if name == "about":
        return "DEATH-HUB is a scam-awareness and defensive public-source research assistant."
    if name == "version":
        return "DEATH-HUB version 1.0.0"
    if name == "privacy":
        return "Do not submit passwords, authentication codes, banking details, private addresses, or sensitive personal information. Case-note commands in this starter build are templates, not persistent private storage."
    if name == "help":
        return "Use `/commands` to see available commands. Most research commands accept an optional `query`. Never use DEATH-HUB to target or expose private individuals."
    if name == "commands":
        return "This build registers 100 slash commands. Use Discord's `/` menu to browse them."
    if name in {"scamreport","casecreate","caseview","caseclose","caseupdate","evidenceadd","evidencelist","timeline","exportreport","intelbrief","reportscam","reportphishing","reportwebsite","reportimpersonation","reportstatus","watchlist","watchadd","watchremove","watchlistview","alertcreate","alertlist","alertdelete","researchreport"}:
        return ("**Template**\n"
                f"Reference: {q or '[add reference]'}\n"
                "Summary: [brief factual description]\n"
                "Evidence: [public URL or message excerpt, with personal data removed]\n"
                "Date observed: [date/time]\n"
                "Assessment: [unverified / likely / confirmed]\n"
                "Next step: verify through an official channel.")
    if not q:
        return "This command is ready. Add a short query to get a focused checklist or template."
    return (f"**{name.replace('_',' ').title()}**\n"
            f"Query: `{q[:700]}`\n"
            "Use independently verifiable public sources, record source URLs and dates, and distinguish facts from assumptions. This command does not identify private individuals or bypass access controls.")

def bot_latency():
    return getattr(_bot, "latency", 0.0) * 1000

_bot = None

def register_commands(bot):
    global _bot
    _bot = bot
    def make_callback(command_name):
        async def callback(interaction: discord.Interaction, query: str = ""):
            try:
                result = analyse(command_name, query)
                await interaction.response.send_message(result[:1900], ephemeral=command_name in {
                    "casecreate","caseview","caseclose","caseupdate","evidenceadd","evidencelist",
                    "timeline","exportreport","watchadd","watchremove","watchlistview"
                })
            except Exception:
                await interaction.response.send_message(
                    "The command encountered an error. Try again with simpler input.",
                    ephemeral=True
                )
        callback.__annotations__ = {"interaction": discord.Interaction, "query": str, "return": None}
        return callback

    for command_name, description in COMMANDS:
        cmd = app_commands.Command(
            name=command_name,
            description=description[:100],
            callback=make_callback(command_name)
        )
        bot.tree.add_command(cmd)
