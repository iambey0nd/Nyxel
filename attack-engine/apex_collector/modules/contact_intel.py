"""
ContactIntel (v2.0)
High-confidence extraction of emails, phones, and names.

What makes this better than regex-only:
- Confidence scoring per contact (how sure are we this is real?)
- Context harvesting (what's near the email/phone in the DOM?)
- Phone normalization to E.164 international format
- Name-email-phone correlation (grouping into contact cards)
- Source tagging (mailto link vs regex match vs schema.org)
- False positive filtering (removes version numbers, dates, filenames)
"""

import re
import json
from bs4 import BeautifulSoup
from urllib.parse import urlparse


# ─── Regex Patterns ────────────────────────────────────────────────────────

EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,10}\b"
)

# Strict phone regex — requires real-world phone formatting.
# Matches: +91-9876543210, (415) 555-0172, +44 20 7946 0958, 044-2345-6789
# Does NOT match: bare ISBNs (978-0-...), coordinates (19.025), year-ranges (1946-1961)
PHONE_RE = re.compile(
    r"""
    (?:
        # International format: +XX or 00XX followed by grouped digits
        (?:\+|00)\d{1,3}[\s\-.]\d{2,4}(?:[\s\-.]\d{2,6}){1,4}
    |
        # US/NANP format: (area) exchange-number  e.g. (415) 555-0172
        \(\d{2,4}\)[\s\-]?\d{3,4}[\s\-]?\d{4}
    |
        # Hyphen/dot-grouped local numbers with 3+ groups  e.g. 044-2345-6789
        # Uses hyphens ONLY for dot-grouped to avoid matching IP fragments (59.161.181)
        \d{2,5}-\d{3,5}-\d{3,5}
    )
    """,
    re.VERBOSE
)

# Strict phone: only flag if has plausible digit count (7-15)
def is_valid_phone(raw: str) -> bool:
    """
    Strict phone validation — eliminates the most common false positives:
    ISBNs, OCLC catalog IDs, years, date fragments, coordinates, IP addresses,
    and unformatted digit strings that the regex frequently matches.
    """
    raw_s = raw.strip()
    digits = re.sub(r"\D", "", raw_s)

    # Must have 7-15 digits (E.164 range)
    if not (7 <= len(digits) <= 15):
        return False

    # Reject pure unformatted digit strings — legitimate phone numbers in
    # free text almost always carry at least one separator (+, -, space, ())
    if re.fullmatch(r'\d+', raw_s):
        return False

    # Reject IPv4 addresses — both full (x.x.x.x) and partial (x.x.x)
    if re.fullmatch(r'\d{1,3}\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?', raw_s):
        return False

    # Reject decimal numbers (coordinates, ratios)  e.g. "19.02500", "72.83389"
    if re.fullmatch(r'\d+\.\d+', raw_s):
        return False

    # Reject date fragments  e.g. "( 1891-04-14 ) 14", "1946-1961", "(1907-2007)"
    if re.search(r'1[6-9]\d{2}[-\u2013/](?:\d{2}[-/])?\d{2,4}', raw_s):
        return False
    if re.search(r'\(\s*1[6-9]\d{2}\s*[-\u2013]\s*(?:1[6-9]|20)\d{2}\s*\)', raw_s):
        return False

    # Reject ISBN-13 (13 digits beginning with 978 or 979)
    if re.fullmatch(r'97[89]\d{10}', digits):
        return False

    # Reject ISSN-style patterns  e.g. "2394-4811", "0085-6401" (NNNN-NNNN)
    if re.fullmatch(r'\d{4}-\d{4}', raw_s):
        return False

    # Reject catalog / OCLC-style IDs that start with multiple zeros
    if digits.startswith('00') and len(digits) <= 10:
        return False

    return True

def normalize_phone(raw: str) -> str:
    """Strip to digits+leading+, return normalized string."""
    digits = re.sub(r"[^\d+]", "", raw.strip())
    return digits if digits else raw.strip()

# Obfuscated email patterns (anti-scrape techniques)
OBFUSCATED_EMAIL_PATTERNS = [
    # "user [at] domain [dot] com"
    (re.compile(r"([\w._%+\-]+)\s*\[at\]\s*([\w.\-]+)\s*\[dot\]\s*([A-Za-z]{2,7})", re.I),
     lambda m: f"{m.group(1)}@{m.group(2)}.{m.group(3)}"),
    # "user (at) domain (dot) com"
    (re.compile(r"([\w._%+\-]+)\s*\(at\)\s*([\w.\-]+)\s*\(dot\)\s*([A-Za-z]{2,7})", re.I),
     lambda m: f"{m.group(1)}@{m.group(2)}.{m.group(3)}"),
    # "user AT domain DOT com"
    (re.compile(r"([\w._%+\-]+)\s+AT\s+([\w.\-]+)\s+DOT\s+([A-Za-z]{2,7})"),
     lambda m: f"{m.group(1)}@{m.group(2)}.{m.group(3)}"),
    # "user@domain DOT com"
    (re.compile(r"([\w._%+\-]+@[\w.\-]+)\s+DOT\s+([A-Za-z]{2,7})", re.I),
     lambda m: f"{m.group(1)}.{m.group(2)}"),
    # HTML entity obfuscation: &#64; = @, &#46; = .
    (re.compile(r"([\w._%+\-]+)(?:&#64;|&amp;#64;)([\w.\-]+)(?:&#46;|&amp;#46;)([A-Za-z]{2,7})", re.I),
     lambda m: f"{m.group(1)}@{m.group(2)}.{m.group(3)}"),
]

# Numbers that follow these keywords are citation/reference IDs, not phones
CITATION_CONTEXT_RE = re.compile(
    r'\b(?:isbn|oclc|pmid|doi|issn|lccn|asin|jstor|arxiv|bibcode|s2cid|'  # academic
    r'ref|cite|citation|footnote|note|p\.|pp\.|vol\.|no\.|pg\.)\b',
    re.I
)

# False positive email filters
EMAIL_FP_PATTERNS = [
    r"\.(?:png|jpg|gif|svg|webp|ico|css|js|ts|tsx|jsx|woff|ttf|mp4|mp3|pdf)$",
    r"^(?:example|test|noreply|no-reply|sample|dummy|placeholder)@",
    r"@(?:example|test|localhost|yourdomain|domain|email|company)\.(?:com|org|net)$",
    r"@\d",                         # user@123 (image references)
    r"sentry\.io",
    r"@schemas\.",
    r"@w3\.org",
    r"@xmlsoap\.org",
]

def is_false_positive_email(email: str) -> bool:
    email_lower = email.lower()
    # Hard requirement: must contain @ — bare domains/URLs are not emails
    if '@' not in email_lower:
        return True
    # Local part (before @) must be non-empty and at least 1 char
    local = email_lower.split('@')[0]
    if not local or len(local) < 1:
        return True
    return any(re.search(p, email_lower) for p in EMAIL_FP_PATTERNS)

# Name patterns
NAME_RE = re.compile(
    r"\b([A-Z][a-z]{1,20}(?:\s[A-Z][a-z]{1,20}){1,3})\b"
)

TITLE_KEYWORDS = {
    'CEO', 'CTO', 'CFO', 'COO', 'CPO', 'CMO', 'CSO', 'CISO',
    'Director', 'Manager', 'Founder', 'Co-Founder', 'President',
    'VP', 'Vice President', 'Head', 'Lead', 'Principal', 'Senior',
    'Engineer', 'Developer', 'Designer', 'Consultant', 'Partner',
    'Associate', 'Officer', 'Analyst', 'Architect', 'Specialist',
    'Coordinator', 'Executive', 'Administrator', 'Supervisor',
    'Professor', 'Dr', 'Dr.', 'PhD',
}

NOT_A_NAME = {
    # Common UI / nav words
    'The', 'This', 'That', 'These', 'Those', 'What', 'When', 'Where',
    'Home', 'About', 'Contact', 'Login', 'Sign', 'Click', 'Here',
    'Read', 'More', 'View', 'All', 'New', 'Get', 'Our', 'Your',
    'Privacy', 'Policy', 'Terms', 'Service', 'Cookie', 'Learn',
    'Back', 'Next', 'Previous', 'Continue', 'Submit', 'Cancel',
    # Months / days
    'January', 'February', 'March', 'April', 'May', 'June',
    'July', 'August', 'September', 'October', 'November', 'December',
    'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday',
    # Government / legislative bodies  (e.g. "Rajya Sabha", "British Cabinet")
    'Sabha', 'Cabinet', 'Parliament', 'Council', 'Committee', 'Congress',
    'Senate', 'Assembly', 'Ministry', 'Department', 'Bureau', 'Commission',
    'Government', 'Administration', 'Legislature', 'Judiciary',
    # Geographic / political adjectives (e.g. "British War", "Indian National")
    'British', 'Indian', 'American', 'European', 'Asian', 'African',
    'Western', 'Eastern', 'Northern', 'Southern', 'Central', 'Global',
    'National', 'International', 'Federal', 'Imperial', 'Colonial',
    # Entities / organisations  (e.g. "Picture Gallery", "War Cabinet")
    'War', 'World', 'Empire', 'Union', 'Alliance', 'Coalition',
    'Gallery', 'Museum', 'Library', 'Institute', 'Foundation',
    'Society', 'Association', 'Federation', 'Organisation', 'Organization',
    # Common verb / article words that appear Title-Cased in headlines
    'Bridged', 'Founded', 'Established', 'Published', 'Released',
    'Second', 'Third', 'First', 'Two', 'Three', 'Four', 'Five',
    'Who', 'Which', 'With', 'From', 'Into', 'Upon', 'Over', 'Under',
    # Wikipedia-specific
    'File', 'Template', 'Category', 'Special', 'Help', 'Portal', 'Talk',
    'Picture', 'Photo', 'Image', 'Map', 'Table', 'List',
    # Generic false-positive components
    'Other', 'Some', 'Any', 'None', 'Only', 'Such', 'Econt',
    # Content category labels — e.g. "Fake News", "Fake Video", "Fake Audio"
    # These appear as section headings on misinformation/cybersecurity sites
    'Fake', 'Real', 'Deep', 'Live', 'Audio', 'Video', 'News', 'Media',
    'Content', 'Case', 'Report', 'Alert', 'Threat', 'Attack', 'Scam',
    'Check', 'Detect', 'Analysis', 'Sample', 'Demo', 'Example',
    # Cybersecurity product / feature names that look like names
    'Cyber', 'Digital', 'Online', 'Virtual', 'Smart', 'Auto',
    'Trace', 'Track', 'Scan', 'Block', 'Shield', 'Guard',
}


class ContactIntel:
    """
    Extracts contacts with confidence scoring and source attribution.
    Groups emails, phones, and names into correlated contact cards.
    """

    def extract_all(self, html: str, base_url: str) -> dict:
        soup = BeautifulSoup(html, 'lxml')
        visible_text = soup.get_text(separator=' ', strip=True)

        emails    = self._extract_emails(html, soup, visible_text)
        phones    = self._extract_phones(html, soup, visible_text)
        names     = self._extract_names(soup, visible_text)
        cards     = self._correlate_contacts(soup, emails, phones, names)

        return {
            "emails":         emails,
            "phones":         phones,
            "names":          names,
            "contact_cards":  cards,
            "high_confidence_emails": [e for e in emails if e["confidence"] >= 80],
            "high_confidence_phones": [p for p in phones if p["confidence"] >= 70],
        }

    # ------------------------------------------------------------------ #
    #  EMAILS
    # ------------------------------------------------------------------ #

    def _extract_emails(self, html: str, soup, visible_text: str) -> list:
        seen = {}

        def add(email: str, source: str, confidence: int, context: str = ""):
            email = email.strip().lower()
            if not email or is_false_positive_email(email):
                return
            if email not in seen or seen[email]["confidence"] < confidence:
                seen[email] = {
                    "email":      email,
                    "source":     source,
                    "confidence": confidence,
                    "context":    context[:120],
                }

        # 1. mailto: links — highest confidence (100)
        for a in soup.find_all("a", href=True):
            href = a["href"]
            if href.lower().startswith("mailto:"):
                email = href[7:].split("?")[0].strip()
                if email:
                    context = a.get_text(strip=True)
                    add(email, "mailto_link", 100, context)

        # 2. Schema.org JSON-LD (95)
        for script in soup.find_all("script", type="application/ld+json"):
            try:
                data = json.loads(script.string or "{}")
                self._mine_jsonld_emails(data, add)
            except Exception:
                pass

        # 3. Obfuscated email patterns in visible text (85)
        for pattern, reconstructor in OBFUSCATED_EMAIL_PATTERNS:
            for m in pattern.finditer(visible_text):
                try:
                    email = reconstructor(m)
                    add(email, "obfuscated_text", 85)
                except Exception:
                    pass

        # 4. Standard regex on full HTML (70)
        for m in EMAIL_RE.finditer(html):
            add(m.group(0), "html_regex", 70)

        # 5. Standard regex on visible text only (75 — cleaner source)
        for m in EMAIL_RE.finditer(visible_text):
            add(m.group(0), "visible_text", 75)

        # 6. Contact page data attributes
        for tag in soup.find_all(attrs={"data-email": True}):
            add(tag["data-email"], "data_attribute", 90)

        return sorted(seen.values(), key=lambda x: -x["confidence"])

    def _mine_jsonld_emails(self, data, add_fn):
        if isinstance(data, dict):
            if "email" in data and isinstance(data["email"], str):
                add_fn(data["email"], "schema_org", 95)
            for v in data.values():
                self._mine_jsonld_emails(v, add_fn)
        elif isinstance(data, list):
            for item in data:
                self._mine_jsonld_emails(item, add_fn)

    # ------------------------------------------------------------------ #
    #  PHONES
    # ------------------------------------------------------------------ #

    def _extract_phones(self, html: str, soup, visible_text: str) -> list:
        seen = {}

        def add(raw: str, source: str, confidence: int, context: str = ""):
            raw = raw.strip()
            if not raw or not is_valid_phone(raw):
                return
            normalized = normalize_phone(raw)
            if normalized not in seen or seen[normalized]["confidence"] < confidence:
                seen[normalized] = {
                    "raw":        raw,
                    "normalized": normalized,
                    "source":     source,
                    "confidence": confidence,
                    "context":    context[:100],
                }

        # 1. tel: links — highest confidence (100)
        for a in soup.find_all("a", href=True):
            href = a["href"]
            if href.lower().startswith("tel:"):
                phone = href[4:].strip()
                if phone:
                    add(phone, "tel_link", 100, a.get_text(strip=True))

        # 2. Schema.org (95)
        for script in soup.find_all("script", type="application/ld+json"):
            try:
                data = json.loads(script.string or "{}")
                self._mine_jsonld_phones(data, add)
            except Exception:
                pass

        # 3. WhatsApp wa.me links (phone in URL)
        for a in soup.find_all("a", href=re.compile(r"wa\.me/", re.I)):
            match = re.search(r"wa\.me/(\+?\d{7,15})", a["href"])
            if match:
                add(match.group(1), "whatsapp_link", 95)

        # 4. data-phone attributes
        for tag in soup.find_all(attrs={"data-phone": True}):
            add(tag["data-phone"], "data_attribute", 90)

        # 5. Regex on visible text (70) — strict context guards
        for m in PHONE_RE.finditer(visible_text):
            candidate = m.group(0).strip()
            digits = re.sub(r"\D", "", candidate)
            if len(digits) < 7:
                continue
            # Skip version-like context (v1.2.3)
            before = visible_text[max(0, m.start()-3):m.start()]
            if re.search(r"v\d+\.", before, re.I):
                continue
            # Skip citation / reference context (ISBN, OCLC, DOI, PMID…)
            # These reference IDs look like phone numbers on academic pages.
            citation_window = visible_text[max(0, m.start()-100):m.start()]
            if CITATION_CONTEXT_RE.search(citation_window):
                continue
            add(candidate, "visible_text", 70)

        return sorted(seen.values(), key=lambda x: -x["confidence"])

    def _mine_jsonld_phones(self, data, add_fn):
        if isinstance(data, dict):
            for key in ("telephone", "phone", "faxNumber", "phoneNumber"):
                if key in data and isinstance(data[key], str):
                    add_fn(data[key], "schema_org", 95)
            for v in data.values():
                self._mine_jsonld_phones(v, add_fn)
        elif isinstance(data, list):
            for item in data:
                self._mine_jsonld_phones(item, add_fn)

    # ------------------------------------------------------------------ #
    #  NAMES
    # ------------------------------------------------------------------ #

    def _extract_names(self, soup, visible_text: str) -> list:
        seen = {}

        def add(name: str, role: str, source: str, confidence: int):
            name = name.strip()
            if not name or len(name) < 4:
                return
            # Filter out common non-name title-case phrases
            words = name.split()
            if any(w in NOT_A_NAME for w in words):
                return
            key = name.lower()
            if key not in seen or seen[key]["confidence"] < confidence:
                seen[key] = {
                    "name":       name,
                    "role":       role.strip() if role else "",
                    "source":     source,
                    "confidence": confidence,
                }

        # 1. Schema.org Person (95)
        for script in soup.find_all("script", type="application/ld+json"):
            try:
                data = json.loads(script.string or "{}")
                self._mine_jsonld_names(data, add)
            except Exception:
                pass

        # 2. HTML meta author tag (85)
        meta_author = soup.find("meta", attrs={"name": "author"})
        if meta_author and meta_author.get("content"):
            add(meta_author["content"], "", "meta_author", 85)

        # 3. hCard / vCard microformat (85)
        HONORIFICS = re.compile(
            r'^(?:Pandit|Shri|Sri|Smt|Shrimati|Mr\.?|Mrs\.?|Ms\.?|Miss|'
            r'Dr\.?|Prof\.?|Hon\.?|Rev\.?|Sir|Lord|Lady|Dame)\s+',
            re.I
        )
        for vcf in soup.find_all(class_=re.compile(r"h-card|vcard|hcard", re.I)):
            name_tag = vcf.find(class_=re.compile(r"p-name|fn|n", re.I))
            role_tag = vcf.find(class_=re.compile(r"p-job-title|title|role|p-org", re.I))
            if name_tag:
                raw_name = name_tag.get_text(separator=' ', strip=True)
                raw_name = re.sub(r'\s+', ' ', raw_name)
                # Strip honorific prefix (e.g. 'PanditJawaharlal Nehru' → 'Jawaharlal Nehru')
                # Also handle no-space concatenations like 'PanditJawaharlal'
                raw_name = re.sub(r'^(?:Pandit|Shri|Sri|Smt|Shrimati)', '', raw_name).strip()
                raw_name = HONORIFICS.sub('', raw_name).strip()
                
                raw_role = role_tag.get_text(separator=' ', strip=True) if role_tag else ""
                raw_role = re.sub(r'\s+', ' ', raw_role)
                
                add(raw_name, raw_role, "hcard", 85)

        # 4. Team/staff/about section DOM cards (75)
        team_containers = soup.find_all(
            class_=re.compile(r"team|member|staff|person|author|bio|card|profile|employee", re.I)
        )
        for container in team_containers:
            for h in container.find_all(["h1", "h2", "h3", "h4", "h5", "strong"]):
                name_text = h.get_text(strip=True)
                if not NAME_RE.match(name_text) or len(name_text.split()) < 2:
                    continue
                role = ""
                for sib in h.find_next_siblings(["p", "span", "div", "small"])[:2]:
                    text = sib.get_text(strip=True)
                    if any(t.lower() in text.lower() for t in TITLE_KEYWORDS) and len(text) < 80:
                        role = text
                        break
                add(name_text, role, "team_section", 75)

        # 5. Byline patterns: "By John Smith" / "Author: John Smith"
        byline_re = re.compile(
            r"(?:By|Author|Written by|Posted by|Published by)[:\s]+([A-Z][a-z]{1,20} [A-Z][a-z]{1,20}(?:\s[A-Z][a-z]{1,20})?)",
        )
        for m in byline_re.finditer(visible_text):
            candidate = m.group(1)
            words = candidate.split()
            # Both words must be plausible name segments (not in NOT_A_NAME, not too short)
            if all(len(w) >= 2 and w not in NOT_A_NAME for w in words):
                add(candidate, "", "byline", 80)

        # 6. "Name, Title" regex patterns in text (60)
        name_title_re = re.compile(
            r"([A-Z][a-z]+ [A-Z][a-z]+(?:\s[A-Z][a-z]+)?)"
            r"\s*[,\-–|]\s*"
            r"(" + "|".join(re.escape(t) for t in TITLE_KEYWORDS) + r"[^.\n]{0,50})"
        )
        for m in name_title_re.finditer(visible_text):
            add(m.group(1), m.group(2), "text_pattern", 60)

        return sorted(seen.values(), key=lambda x: -x["confidence"])

    def _mine_jsonld_names(self, data, add_fn):
        if isinstance(data, dict):
            dtype = data.get("@type", "")
            if dtype in ("Person", "Employee", "author", "Author"):
                name = data.get("name", "")
                role = data.get("jobTitle", "") or data.get("roleName", "")
                if name:
                    add_fn(name, role, "schema_org", 95)
            for key in ("author", "creator", "contributor", "member", "employee",
                        "contactPoint", "founder", "alumni"):
                val = data.get(key)
                if isinstance(val, (dict, list)):
                    self._mine_jsonld_names(val, add_fn)
            for v in data.values():
                if isinstance(v, (dict, list)):
                    self._mine_jsonld_names(v, add_fn)
        elif isinstance(data, list):
            for item in data:
                self._mine_jsonld_names(item, add_fn)

    # ------------------------------------------------------------------ #
    #  CONTACT CARD CORRELATION
    # ------------------------------------------------------------------ #

    def _correlate_contacts(self, soup, emails: list, phones: list, names: list) -> list:
        """
        Groups name + email + phone into contact cards when they appear
        near each other in the DOM.
        Also correlates by email prefix matching a name (john.smith@ → John Smith).
        """
        cards = []

        # Strategy 1: DOM proximity — find containers that hold both a name and contact info
        contact_containers = soup.find_all(
            class_=re.compile(r"team|member|staff|person|author|bio|card|profile|employee|contact", re.I)
        )

        for container in contact_containers:
            text = container.get_text(separator=" ", strip=True)

            # Find emails in this container
            container_emails = [
                e["email"] for e in emails
                if e["email"] in text.lower()
            ]
            # Find phones in this container
            container_phones = [
                p["raw"] for p in phones
                if p["raw"] in text
            ]
            # Find names in this container (heading tags)
            container_names = []
            for h in container.find_all(["h1","h2","h3","h4","h5","strong"]):
                t = h.get_text(strip=True)
                if NAME_RE.match(t) and len(t.split()) >= 2:
                    container_names.append(t)

            if container_names or container_emails:
                role = ""
                # Look for role in direct child tags only (not entire container text)
                # This prevents role = "Name + Title + Email" concatenation
                for tag in container.find_all(["p", "span", "small"]):
                    # Skip tags that contain an email address — those are contact tags, not role tags
                    t = tag.get_text(strip=True)
                    if '@' in t:
                        continue
                    # Skip the name itself being echoed as a role
                    if any(name.lower() in t.lower() for name in container_names):
                        continue
                    if any(kw.lower() in t.lower() for kw in TITLE_KEYWORDS) and 3 < len(t) < 80:
                        role = t
                        break

                # Prevent many-to-many pollution in team list containers
                # e.g., a card with 3 names and 3 emails.
                # Strategy 2 (prefix matching) will pair them correctly.
                if len(container_names) > 1 and len(container_emails) > 1:
                    continue

                cards.append({
                    "names":  container_names,
                    "emails": container_emails,
                    "phones": container_phones,
                    "role":   role,
                    "source": "dom_proximity",
                })

        # Strategy 2: Email prefix → name matching
        # e.g. john.smith@company.com → look for "John Smith" in names list
        name_set = {n["name"].lower(): n for n in names}
        for email_entry in emails:
            email = email_entry["email"]
            prefix = email.split("@")[0].replace(".", " ").replace("_", " ").replace("-", " ").lower()
            for name_key, name_entry in name_set.items():
                # Check if the email prefix matches the name approximately
                name_parts = name_key.split()
                if all(part in prefix for part in name_parts) or \
                   all(part in name_key for part in prefix.split() if len(part) > 2):
                    # Match found — create a card
                    existing = next((c for c in cards if email in c.get("emails",[])), None)
                    if existing:
                        if name_entry["name"] not in existing["names"]:
                            existing["names"].append(name_entry["name"])
                    else:
                        cards.append({
                            "names":  [name_entry["name"]],
                            "emails": [email],
                            "phones": [],
                            "role":   name_entry.get("role", ""),
                            "source": "email_prefix_match",
                        })

        # Deduplicate cards by email set AND by primary person name
        # A card for "Major Vineet Kumar" with email A,B,C and another with just C
        # previously both passed (different frozensets). Now we also check person name.
        seen_emails  = set()
        seen_names   = set()
        unique_cards = []
        for card in cards:
            email_key = frozenset(card.get("emails", []))
            # Primary name key — first name in the names list, normalised lowercase
            name_key  = card.get("names", [""])[0].lower().strip() if card.get("names") else ""

            # Skip if: same email set already seen
            if email_key and email_key in seen_emails:
                continue
            # Skip if: this person already appeared in another card WITH emails
            # (prevents "Major Vineet Kumar" appearing twice with different email subsets)
            if name_key and name_key in seen_names and email_key:
                continue

            if email_key:
                seen_emails.add(email_key)
            if name_key:
                seen_names.add(name_key)

            unique_cards.append(card)

        return unique_cards
