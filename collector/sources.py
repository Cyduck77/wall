"""Source list for the wall collector.

kind:
  news      - journalism / news sites
  vendor    - vendor & research blogs
  advisory  - government / CERT advisories
  social    - community (Reddit etc.)
A failing source is skipped for that run; it never breaks the build.
Sources in STRICT mix general tech/sponsored content: their items are kept
only when the headline itself is about security.
"""

RSS = [
    # --- news ---
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "news"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "news"),
    ("The Record", "https://therecord.media/feed", "news"),
    ("SecurityWeek", "https://www.securityweek.com/feed/", "news"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml", "news"),
    ("KrebsOnSecurity", "https://krebsonsecurity.com/feed/", "news"),
    ("Help Net Security", "https://www.helpnetsecurity.com/feed/", "news"),
    ("The Register", "https://www.theregister.com/security/headlines.atom", "news"),
    ("Infosecurity Magazine", "https://www.infosecurity-magazine.com/rss/news/", "news"),
    ("CyberScoop", "https://cyberscoop.com/feed/", "news"),
    ("Security Affairs", "https://securityaffairs.com/feed", "news"),
    ("DataBreaches.net", "https://databreaches.net/feed/", "news"),
    ("The Cyber Express", "https://thecyberexpress.com/feed/", "news"),
    ("Hackread", "https://hackread.com/feed/", "news"),
    ("Cybersecurity Dive", "https://www.cybersecuritydive.com/feeds/news/", "news"),
    ("Cybernews", "https://news.google.com/rss/search?q=site:cybernews.com+when:7d&hl=en-US&gl=US&ceid=US:en", "news"),
    # --- vendor / research ---
    ("Cisco Talos", "https://blog.talosintelligence.com/rss/", "vendor"),
    ("Unit 42", "https://unit42.paloaltonetworks.com/feed/", "vendor"),
    ("Microsoft Security", "https://www.microsoft.com/en-us/security/blog/feed/", "vendor"),
    ("Google Threat Intel", "https://cloud.google.com/blog/topics/threat-intelligence/rss/", "vendor"),
    ("Securelist", "https://securelist.com/feed/", "vendor"),
    ("WeLiveSecurity", "https://www.welivesecurity.com/en/rss/feed/", "vendor"),
    ("Malwarebytes Labs", "https://www.malwarebytes.com/blog/feed/index.xml", "vendor"),
    ("Schneier", "https://www.schneier.com/feed/atom/", "vendor"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml", "vendor"),
    # --- advisories ---
    ("CISA", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "advisory"),
    # --- regional: Greece, Cyprus, EU, UK ---
    ("SecNews.gr", "https://www.secnews.gr/feed/", "news"),
    ("Greek press", "https://news.google.com/rss/search?q=" + "(κυβερνοεπίθεση+OR+χάκερ+OR+χάκερς+OR+%22διαρροή+δεδομένων%22+OR+ransomware+OR+κυβερνοασφάλεια+OR+%22δίωξη+ηλεκτρονικού+εγκλήματος%22)+when:7d&hl=el&gl=GR&ceid=GR:el", "news"),
    ("Cypriot press", "https://news.google.com/rss/search?q=" + "(κυβερνοεπίθεση+OR+χάκερ+OR+%22διαρροή+δεδομένων%22+OR+ransomware+OR+cyberattack+OR+hackers+OR+%22data+breach%22)+Κύπρος+OR+Cyprus+when:7d&hl=el&gl=CY&ceid=CY:el", "news"),
    ("eKathimerini", "https://news.google.com/rss/search?q=site:ekathimerini.com+(cyber+OR+hackers+OR+breach+OR+ransomware+OR+scam)+when:7d&hl=en-US&gl=US&ceid=US:en", "news"),
    ("NCSC UK", "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml", "advisory"),
    # ENISA discontinued its RSS feeds -> follow EU agencies through Google News
    ("EU agencies", "https://news.google.com/rss/search?q=(ENISA+OR+%22CERT-EU%22+OR+(Europol+cyber))+when:7d&hl=en-US&gl=US&ceid=US:en", "news"),
    ("CERT-EU", "https://cert.europa.eu/publications/security-guidance-rss", "advisory"),
    # --- community ---
    # Reddit blocks GitHub Actions IPs (429/404) -> re-add later via a different route
]

HIBP_BREACHES = "https://haveibeenpwned.com/api/v3/breaches"   # free, no key
CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
RANSOMWARE_LIVE = "https://api.ransomware.live/v2/recentvictims"

STRICT = {"Cybernews", "The Register", "Hackread", "SecNews.gr", "Greek press", "Cypriot press", "eKathimerini", "EU agencies"}
# Google News feeds that aggregate many outlets: show the real outlet as the source
GNEWS_OUTLETS = {"Greek press", "Cypriot press", "EU agencies"}
SKIP_TITLE = r"^ISC Stormcast|^Sponsored|^\[sponsored\]|webinar"

# --- social (no accounts needed: public endpoints) ---
# handles verified active on 2026-11-19
BLUESKY = [
    ("Kevin Beaumont", "doublepulsar.com"),
    ("Catalin Cimpanu", "campuscodi.risky.biz"),
    ("HackManac", "hackmanac.com"),
    ("FalconFeeds", "falconfeedsio.bsky.social"),
    ("404 Media", "404media.co"),
]
MASTODON = [  # (name, instance, account)
    ("Brian Krebs", "infosec.exchange", "briankrebs"),
    ("Will Dormann", "infosec.exchange", "wdormann"),
]
TELEGRAM = [  # public web preview t.me/s/<channel>
    ("DarkfeedNews", "DarkfeedNews"),
    ("vx-underground", "vxunderground"),
]
