from __future__ import annotations
"""
FormIntel (v2.0)
Comprehensive form and login field detection.
Covers: standard forms, headless div-forms, shadow DOM (via Playwright),
multi-step flows, and JS-only input wiring.
"""

import re
from bs4 import BeautifulSoup
from urllib.parse import urljoin


# Field classification rules — ordered by specificity
FIELD_SIGNALS = {
    "email":    ["email", "e-mail", "mail", "username", "user", "login", "account"],
    "password": ["password", "passwd", "pass", "pwd", "secret"],
    "phone":    ["phone", "mobile", "tel", "cell", "contact"],
    "name":     ["name", "fullname", "first", "last", "fname", "lname"],
    "otp":      ["otp", "code", "token", "2fa", "verify", "pin"],
    "search":   ["search", "query", "q", "keyword", "find"],
    "captcha":  ["captcha", "recaptcha", "g-recaptcha", "hcaptcha"],
}

LOGIN_KEYWORDS = {"login", "signin", "sign-in", "authenticate", "auth", "session"}
# 'create' and 'account' alone are too generic — Wikipedia's edit form has
# action=index.php and fields named 'wpSummary', which previously matched 'account'.
# Require at least one compound registration-specific keyword.
REGISTER_KEYWORDS = {"register", "signup", "sign-up", "create_account", "create-account",
                     "join", "new_user", "newuser", "userreg"}
CONTACT_KEYWORDS = {"contact", "message", "enquiry", "inquiry", "support", "feedback"}
SEARCH_KEYWORDS = {"search", "find", "query", "lookup"}
RESET_KEYWORDS = {"reset", "forgot", "recover", "password"}


def classify_field(name: str, id_: str, type_: str, placeholder: str, autocomplete: str) -> str:
    """Classify a field based on all its attributes."""
    combined = " ".join([
        str(name or ""), str(id_ or ""), str(placeholder or ""), str(autocomplete or "")
    ]).lower()

    if type_ == "password":
        return "password"
    if type_ == "email":
        return "email"
    if type_ in ("tel", "phone"):
        return "phone"
    if type_ == "search":
        return "search"
    if type_ in ("submit", "button", "reset", "hidden", "file", "checkbox", "radio"):
        return type_

    for field_type, keywords in FIELD_SIGNALS.items():
        if any(kw in combined for kw in keywords):
            return field_type

    return "text"


def classify_form(form_id: str, form_class: str, action: str, field_types: list, field_names: list) -> str:
    """Determine what a form is for based on context + fields."""
    context = " ".join([str(form_id or ""), str(form_class or ""), str(action or "")]).lower()
    fields_str = " ".join(field_names).lower()
    all_context = context + " " + fields_str

    has_password = "password" in field_types
    has_email    = "email" in field_types
    has_name     = "name" in field_types
    has_otp      = "otp" in field_types

    if any(kw in all_context for kw in RESET_KEYWORDS):
        return "password_reset"
    if has_otp:
        return "mfa_otp"
    if has_password and has_email and has_name:
        return "registration"
    if has_password and (has_email or any(kw in all_context for kw in LOGIN_KEYWORDS)):
        return "login"
    if has_password:
        return "password_form"
    if any(kw in all_context for kw in REGISTER_KEYWORDS):
        return "registration"
    if any(kw in all_context for kw in CONTACT_KEYWORDS):
        return "contact"
    if any(kw in all_context for kw in SEARCH_KEYWORDS):
        return "search"

    return "unknown"


class FormIntel:
    """
    Detects and classifies all form types on a page.
    Handles standard HTML forms, headless div-forms, and multi-step flows.
    """

    def extract_forms(self, html: str, base_url: str,
                      global_seen_sigs: set | None = None) -> dict:
        """
        Main entry point. Returns categorized form intelligence.

        global_seen_sigs: optional set shared across all pages in a crawl.
          When provided, forms that already appeared on a previous page are
          not reported again — eliminates per-page repetition of nav/search bars.
        """
        soup = BeautifulSoup(html, 'lxml')

        standard_forms = self._extract_standard_forms(soup, base_url,
                                                       global_seen_sigs=global_seen_sigs)
        headless_forms = self._extract_headless_forms(soup, base_url)
        all_forms = standard_forms + headless_forms

        # Group multi-step forms (same action URL, partial fields each)
        multistep = self._detect_multistep(all_forms)

        return {
            "forms":              all_forms,
            "login_forms":        [f for f in all_forms if f["type"] in ("login", "mfa_otp")],
            "registration_forms": [f for f in all_forms if f["type"] == "registration"],
            "contact_forms":      [f for f in all_forms if f["type"] == "contact"],
            "search_forms":       [f for f in all_forms if f["type"] == "search"],
            "unknown_forms":      [f for f in all_forms if f["type"] == "unknown"],
            "multistep_flows":    multistep,
            "has_captcha":        any(
                any(f2["classified_type"] == "captcha" for f2 in f["fields"])
                for f in all_forms
            ),
            "security_notes":     self._security_notes(all_forms),
        }

    # ------------------------------------------------------------------ #
    #  STANDARD FORMS
    # ------------------------------------------------------------------ #

    def _extract_standard_forms(self, soup, base_url: str,
                                 global_seen_sigs: set | None = None) -> list:
        forms     = []
        # Page-local dedup: prevents the same form appearing twice on one page
        # (e.g. Wikipedia sticky header + main nav — both identical search forms).
        page_seen = set()

        for form in soup.find_all("form"):
            fields      = self._extract_fields(form)
            field_types = [f["classified_type"] for f in fields]
            field_names = [str(f.get("name") or f.get("id") or "") for f in fields]

            action = form.get("action", "")
            if action:
                action = urljoin(base_url, action)

            form_id    = form.get("id", "")
            form_class = " ".join(form.get("class", []))

            form_type = classify_form(form_id, form_class, action, field_types, field_names)

            # Deduplicate within the page (sticky header vs main nav)
            sig = (action, form.get("method", "GET").upper(), frozenset(field_types))
            if sig in page_seen:
                continue
            page_seen.add(sig)

            # Cross-page dedup: if the engine provided a global set,
            # skip forms already reported from a previous page.
            if global_seen_sigs is not None:
                if sig in global_seen_sigs:
                    continue
                global_seen_sigs.add(sig)

            # Extract submit button label (reveals intent)
            submit_label = ""
            for btn in form.find_all(["button", "input"]):
                if btn.get("type") in ("submit", "button") or btn.name == "button":
                    submit_label = btn.get_text(strip=True) or btn.get("value", "")
                    if submit_label:
                        break

            forms.append({
                "source":       "html_form",
                "type":         form_type,
                "action":       action,
                "method":       form.get("method", "GET").upper(),
                "enctype":      form.get("enctype", ""),
                "form_id":      form_id,
                "form_class":   form_class,
                "submit_label": submit_label,
                "has_csrf":     any(
                    "csrf" in str(f.get("name", "")).lower() or
                    "token" in str(f.get("name", "")).lower()
                    for f in fields
                ),
                "has_autocomplete_off": form.get("autocomplete", "").lower() == "off",
                "fields":       fields,
                "field_summary": {t: field_types.count(t) for t in set(field_types)},
            })
        return forms

    def _extract_fields(self, container) -> list:
        """Extract all interactive fields from a form or div container."""
        fields = []
        for tag in container.find_all(["input", "textarea", "select", "button"]):
            name        = tag.get("name", "")
            id_         = tag.get("id", "")
            type_       = tag.get("type", "text").lower()
            placeholder = tag.get("placeholder", "")
            autocomplete = tag.get("autocomplete", "")
            label_text  = self._find_label(tag)

            classified = classify_field(name, id_, type_, placeholder, autocomplete)

            # Never store actual password values
            value = ""
            if type_ not in ("password", "hidden"):
                value = tag.get("value", "")

            fields.append({
                "tag":          tag.name,
                "name":         name,
                "id":           id_,
                "type":         type_,
                "classified_type": classified,
                "placeholder":  placeholder,
                "autocomplete": autocomplete,
                "required":     tag.has_attr("required"),
                "label":        label_text,
                "value":        value[:100],
            })
        return fields

    def _find_label(self, tag) -> str:
        """Find the visible label for an input field."""
        # 1. aria-label attribute
        if tag.get("aria-label"):
            return tag["aria-label"].strip()

        # 2. aria-labelledby pointing to another element
        if tag.get("aria-labelledby"):
            parent_soup = tag.find_parent()
            if parent_soup:
                labeled = parent_soup.find(id=tag["aria-labelledby"])
                if labeled:
                    return labeled.get_text(strip=True)

        # 3. <label for="..."> pointing to this input's id
        field_id = tag.get("id")
        if field_id:
            parent = tag.find_parent()
            if parent:
                label = parent.find("label", attrs={"for": field_id})
                if label:
                    return label.get_text(strip=True)

        # 4. Wrapping <label> element
        label = tag.find_parent("label")
        if label:
            text = label.get_text(strip=True)
            # Remove the field's own value from the label text
            return text[:80]

        # 5. Preceding sibling text
        prev = tag.find_previous_sibling(["label", "span", "p", "div"])
        if prev:
            text = prev.get_text(strip=True)
            if 1 < len(text) < 60:
                return text

        return ""

    # ------------------------------------------------------------------ #
    #  HEADLESS DIV-FORMS
    # ------------------------------------------------------------------ #

    def _extract_headless_forms(self, soup, base_url: str) -> list:
        """
        Finds input groups inside <div> containers that aren't wrapped in <form>.
        These are common in React/Vue SPAs where forms are JS-controlled.

        Fixes applied:
        - Requires 2+ non-checkbox/non-hidden inputs (checkboxes alone are nav toggles)
        - Skips containers matching known navigation widget class/ID patterns
        """
        # Patterns that identify CMS navigation widgets, not real forms
        NAV_CONTAINER_PATTERNS = re.compile(
            r'(?:dropdown|portlet|sidebar|navbar|nav-menu|lang-btn|'  # generic nav
            r'table-of-contents|toc|sticky-header|main-menu|'         # wiki/CMS specific
            r'appearance|variants|page-tools|user-links)',             # MediaWiki Vector
            re.I
        )

        # Find all inputs not inside a <form>
        all_inputs = soup.find_all(["input", "textarea", "select"])
        unowned = [inp for inp in all_inputs if not inp.find_parent("form")]

        if not unowned:
            return []

        # Group inputs by their nearest common ancestor div
        groups = {}
        for inp in unowned:
            container = inp.find_parent(
                lambda tag: tag.name in ("div", "section", "article")
                and (tag.get("class") or tag.get("id"))
            )
            if container:
                key = id(container)
                if key not in groups:
                    groups[key] = {"container": container, "inputs": []}
                groups[key]["inputs"].append(inp)

        forms = []
        for group_data in groups.values():
            container = group_data["container"]

            container_id    = container.get("id", "")
            container_class = " ".join(container.get("class", []))
            combined_sig    = f"{container_id} {container_class}"

            # Skip navigation / dropdown widgets — they are NOT forms
            if NAV_CONTAINER_PATTERNS.search(combined_sig):
                continue

            # Require 2+ non-trivial inputs (checkboxes alone = UI toggles, not forms)
            meaningful_inputs = [
                i for i in group_data["inputs"]
                if i.get("type", "text") not in ("hidden", "submit", "button", "checkbox")
            ]
            if len(meaningful_inputs) < 2:
                continue

            fields      = self._extract_fields(container)
            field_types = [f["classified_type"] for f in fields]
            field_names = [str(f.get("name") or f.get("id") or "") for f in fields]

            action = container.get("data-action", "") or container.get("action", "")
            submit_btn = container.find(
                lambda t: t.name in ("button", "a") and
                any(kw in t.get_text(strip=True).lower() for kw in
                    ["login", "sign in", "submit", "continue", "send", "register"])
            )
            submit_label = submit_btn.get_text(strip=True) if submit_btn else ""

            form_type = classify_form(container_id, container_class, action, field_types, field_names)

            forms.append({
                "source":          "headless_div",
                "type":            form_type,
                "action":          action,
                "method":          "JS",
                "container_id":    container_id,
                "container_class": container_class,
                "submit_label":    submit_label,
                "has_csrf":        False,
                "fields":          fields,
                "field_summary":   {t: field_types.count(t) for t in set(field_types)},
            })

        return forms

    # ------------------------------------------------------------------ #
    #  MULTI-STEP DETECTION
    # ------------------------------------------------------------------ #

    def _detect_multistep(self, forms: list) -> list:
        """
        Identifies multi-step login/register flows.
        Heuristic: multiple forms with the same action URL,
        or forms with only email (step 1) + only password (step 2).
        """
        multistep = []

        # Pattern: email-only form + password-only form on same page
        email_only_forms = [
            f for f in forms
            if "email" in [fld["classified_type"] for fld in f["fields"]]
            and "password" not in [fld["classified_type"] for fld in f["fields"]]
        ]
        password_only_forms = [
            f for f in forms
            if "password" in [fld["classified_type"] for fld in f["fields"]]
            and "email" not in [fld["classified_type"] for fld in f["fields"]]
        ]

        if email_only_forms and password_only_forms:
            multistep.append({
                "type": "email_then_password",
                "step1_fields": email_only_forms[0]["fields"],
                "step2_fields": password_only_forms[0]["fields"],
                "note": "Likely a two-step login (email first, password on next screen)"
            })

        return multistep

    # ------------------------------------------------------------------ #
    #  SECURITY NOTES
    # ------------------------------------------------------------------ #

    def _security_notes(self, forms: list) -> list:
        """Flags security issues in form implementation."""
        notes = []
        for form in forms:
            if form["type"] in ("login", "registration"):
                if not form.get("has_csrf"):
                    notes.append(f"[{form['type'].upper()}] No CSRF token detected — possible CSRF vulnerability")
                if form.get("method") == "GET":
                    notes.append(f"[{form['type'].upper()}] Form submits via GET — credentials in URL")
                if form.get("has_autocomplete_off"):
                    notes.append(f"[{form['type'].upper()}] autocomplete=off set (may indicate sensitive form)")
        return notes


# ─── Playwright shadow DOM extension ──────────────────────────────────────
# Call this from BrowserDriver.fetch() AFTER page.content() to catch
# inputs inside web components (shadow DOM). Requires an active Playwright page.

SHADOW_DOM_SCRIPT = """
() => {
    const results = [];
    function pierce(root) {
        const inputs = root.querySelectorAll('input, textarea, select');
        inputs.forEach(inp => {
            results.push({
                tag: inp.tagName.toLowerCase(),
                name: inp.name || '',
                id: inp.id || '',
                type: inp.type || 'text',
                placeholder: inp.placeholder || '',
                autocomplete: inp.autocomplete || '',
                value: inp.type === 'password' ? '' : (inp.value || ''),
                inShadow: root !== document
            });
        });
        root.querySelectorAll('*').forEach(el => {
            if (el.shadowRoot) pierce(el.shadowRoot);
        });
    }
    pierce(document);
    return results;
}
"""
# Usage in browser_driver.py:
#   shadow_inputs = await page.evaluate(SHADOW_DOM_SCRIPT)
#   data["shadow_dom_inputs"] = shadow_inputs
