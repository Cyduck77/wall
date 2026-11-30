"""Which of the watched regions a story is about: GR, CY, EU, UK.

Signals: country names/adjectives (English + Greek), flags, country-code
domains in victim names, ransomware.live country codes "(GR)", and a short
list of well-known Greek / Cypriot / UK organisations. Greek and Cypriot
stories also count as EU (both are member states).
"""
import re
import unicodedata

EU_MEMBERS = {"AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT",
              "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE"}
EU_NAMES = (r"austria|austrian|belgium|belgian|bulgaria|bulgarian|croatia|croatian|czech|denmark|danish|"
            r"estonia|estonian|finland|finnish|france|french|germany|german|hungary|hungarian|ireland|irish|"
            r"italy|italian|latvia|latvian|lithuania|lithuanian|luxembourg|malta|maltese|netherlands|dutch|"
            r"poland|polish|portugal|portuguese|romania|romanian|slovakia|slovak|slovenia|slovenian|spain|"
            r"spanish|sweden|swedish")


def fold(text):
    t = unicodedata.normalize("NFD", (text or "").lower())
    return "".join(c for c in t if unicodedata.category(c) != "Mn")


RULES = {
    "GR": re.compile(
        r"\bgreece\b|\bgreek\b|\bhellenic (police|republic|train|navy|army|parliament|authority|data protection|"
        r"telecom|post)|\bathens\b|thessaloniki|\bpatras\b|\bcrete\b|heraklion|"
        r"ελλαδ|ελλην|αθην|θεσσαλονικ|πατρ[αω]|κρητ|ηρακλει|πειραι|"
        r"\bote\b|cosmote|piraeus bank|alpha bank|eurobank|national bank of greece|εθνικη τραπεζα|"
        r"\bppc\b|\bδεη\b|eydap|ευδαπ|hellenic train|aegean airlines|\bopap\b|οπαπ|"
        r"δεδδηε|hedno|\bγεσυ\b|\bεφκα\b|e-?efka|\bιδικα\b|gov\.gr|taxisnet|\baade\b|\bααδε\b|"
        r"\bεκπα\b|\bαπθ\b|μετσοβ|διωξη ηλεκτρονικου εγκληματος|ελληνικη αστυνομια|\bελ\.ας\b|"
        r"cyber ?crime division|εθνικη αρχη κυβερνοασφαλειας|αρχη προστασιας δεδομενων"),
    "CY": re.compile(
        r"\bcyprus\b|\bcypriot|nicosia|limassol|larnaca|paphos|famagusta|"
        r"κυπρ|λευκωσ|λεμεσ|λαρνακ|παφο|αμμοχωστ|"
        r"bank of cyprus|hellenic bank|\bcyta\b|\bαρχη τηλεπικοινωνιων\b"),
    "UK": re.compile(
        r"\buk\b|united kingdom|\bbritain\b|\bbritish\b|\bengland\b|\bscotland\b|\bscottish\b|\bwales\b|\bwelsh\b|"
        r"northern ireland|\blondon\b|\bmanchester\b|\bbirmingham\b|\bedinburgh\b|\bglasgow\b|"
        r"\bncsc\b|\bnhs\b|\bhmrc\b|\bofcom\b|\bmi5\b|\bgchq\b|national crime agency|transport for london|\btfl\b|"
        r"marks & spencer|marks and spencer|\bm&s\b|co-op\b|harrods|jaguar land rover|british library|"
        r"ηνωμενο βασιλειο|βρετανι|λονδιν"),
    "EU": re.compile(
        r"\beu\b|european union|european commission|european parliament|\beuropol\b|\beurojust\b|\benisa\b|"
        r"cert-eu|\bnis ?2\b|\bgdpr\b|\bdora\b|cyber resilience act|\bedps\b|"
        r"ευρωπαικ|\bε\.ε\.|κομισιον|ευρωπολ|"
        r"βελγ|γαλλ|γερμαν|ισπαν|ιταλ|δανι[αο]|ολλανδ|σουηδ|φινλανδ|πολων|αυστρι|πορτογαλ|ιρλανδ|ρουμαν|βουλγαρ|"
        r"κροατ|τσεχ|σλοβακ|σλοβεν|ουγγαρ|εσθον|λετον|λιθουαν|λουξεμβουργ|μαλτ|" + EU_NAMES),
}
# Greek-language headlines about domestic institutions rarely say "Greece":
# count them as GR when they name a Greek-style institution and no foreign place.
GREEK_SCRIPT = re.compile(r"[\u0370-\u03ff\u1f00-\u1fff]")
DOMESTIC = re.compile(
    r"μαξιμου|μητσοτακ|πρωθυπουργ|\bευπ\b|γεεθα|υπουργει|κυβερνητικ|κυβερνηση|βουλη|δημο[υςι]|δημαρχ|"
    r"περιφερει|νοσοκομει|πανεπιστημ|σχολει|εφορι|αστυνομ|\bελ\.?ας\b|δικαστ|εισαγγελ|τραπεζ|"
    r"ενοπλες δυναμεις|στρατ[οι]|ναυτικ|πολεμικη αεροπορια|πυροσβεστικ|λιμενικ|εφκα|ταχυδρομ|ελτα|"
    r"ηλεκτρονικου εγκληματος|δεη|ευδαπ|οτε\b")
FOREIGN = re.compile(
    r"ηπα\b|αμερικ|\bcia\b|\bfbi\b|\bnsa\b|πενταγων|ουασινγκτον|τραμπ|βρεταν|ηνωμενο βασιλειο|ην\. βασιλειο|"
    r"λονδιν|ντα[ου]νινγκ|γαλλ|γερμαν|ισπαν|ιταλ|ρωσ|μοσχα|ουκραν|κιν[αεζ]|πεκιν|ιραν|ισραηλ|τουρκ|κυπρ|"
    r"κομισιον|ευρωπαικ|\bε\.?ε\.?\b|βελγ|δανι|ολλανδ|σουηδ|νορβηγ|φινλανδ|πολων|αυστρ|ελβετ|ιαπων|ινδι|κορε|"
    r"αυστραλ|καναδ|μεξικ|βραζιλ|fifa|la liga|\bnato\b|\bνατο\b|πουτιν|ζελενσκ|χαμας|ταιβαν")

FLAGS = {"GR": "🇬🇷", "CY": "🇨🇾", "UK": "🇬🇧", "EU": "🇪🇺"}
FLAG_CODES = {"🇬🇷": "GR", "🇨🇾": "CY", "🇬🇧": "UK", "🇪🇺": "EU"}
TLD = {"GR": re.compile(r"\.gr\b"), "CY": re.compile(r"\.(com\.)?cy\b"), "UK": re.compile(r"\.(co\.)?uk\b")}
CODE_RE = re.compile(r"\(([A-Z]{2})\)\s*$")          # ransomware.live: "... claims Acme (GR)"


def detect(texts):
    """Set of region codes for a list of headlines / victim names."""
    found = set()
    for t in texts:
        if not t:
            continue
        f = fold(t)
        for code, rx in RULES.items():
            if rx.search(f):
                found.add(code)
        for flag, code in FLAG_CODES.items():
            if flag in t:
                found.add(code)
        for code, rx in TLD.items():
            if rx.search(f):
                found.add(code)
        m = CODE_RE.search(t)
        if m:
            cc = m.group(1)
            if cc in ("GR", "CY"):
                found.add(cc)
            elif cc in ("GB", "UK"):
                found.add("UK")
            if cc in EU_MEMBERS:
                found.add("EU")
        # other EU members' flags
        for ch in re.findall(r"[\U0001F1E6-\U0001F1FF]{2}", t):
            cc = "".join(chr(ord(c) - 0x1F1E6 + 65) for c in ch)
            if cc in EU_MEMBERS:
                found.add("EU")
            if cc == "GB":
                found.add("UK")
        if GREEK_SCRIPT.search(t) and not found and DOMESTIC.search(f) and not FOREIGN.search(f):
            found.add("GR")
    if found & {"GR", "CY"}:
        found.add("EU")
    return found


ORDER = ["GR", "CY", "EU", "UK"]


def ordered(codes):
    return [c for c in ORDER if c in codes]
