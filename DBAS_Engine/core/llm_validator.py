import json
import re

import requests


class LLMValidator:
    """
    Independent second opinion on a Nyxel finding, using an LLM to review the
    exact evidence (the request that was sent and the signal the detecting
    module recorded) the same way a human reviewer hand-verifies a finding
    before trusting it -- but automated. Modeled on the practice used
    throughout this codebase: never report a signal without checking it
    against raw evidence first.

    This does not replace Nyxel's own baseline-differential detection logic --
    it runs strictly after a module has already decided something is worth
    reporting, and can only downgrade confidence in that decision (mark it
    UNCERTAIN/FALSE_POSITIVE) or corroborate it (CONFIRMED); it never
    invents new findings.

    Three providers are supported:
      - "anthropic": Claude via the Messages API. Needs a paid API key.
      - "groq": hosted inference (e.g. openai/gpt-oss-120b) via Groq's
        OpenAI-compatible endpoint. Free tier, no credit card, no local
        RAM/CPU cost since it runs on Groq's hardware -- the practical
        default when there's no budget for Anthropic and the local machine
        doesn't have the RAM to run a model of useful quality itself.
      - "ollama": any locally-running Ollama model (e.g. deepseek-r1:8b) via
        its OpenAI-compatible /v1/chat/completions endpoint -- no API key,
        no per-call cost, but needs real spare RAM on the scanning machine.
    """

    ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
    OLLAMA_DEFAULT_BASE_URL = "http://localhost:11434"
    GROQ_DEFAULT_BASE_URL = "https://api.groq.com/openai/v1"

    VERDICTS = ("CONFIRMED", "FALSE_POSITIVE", "NEEDS_FOLLOW_UP")
    SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")

    SYSTEM_PROMPT = (
        "You are a senior penetration tester reviewing findings from an automated "
        "scanner (Nyxel) before they go into a client report. For each finding you "
        "get the vulnerability class, the scanner's severity, the evidence it "
        "recorded, and the exact request that produced that evidence (for a "
        "static-analysis finding, a file location and code snippet instead; the "
        "'method' field says which). Judge only from that evidence; do not assume "
        "facts that aren't in it.\n\n"
        "Close the finding in exactly one of three states:\n"
        "- CONFIRMED: the evidence itself demonstrates the issue (a working "
        "payload and its effect, or for code, attacker input reaching a dangerous "
        "sink with nothing in between).\n"
        "- FALSE_POSITIVE: only when you can name the specific thing that makes "
        "it safe and point to where the evidence shows it, e.g. 'the payload is "
        "HTML-encoded in the response body' or 'the query is parameterized on "
        "line 42'. Put that in blocking_control. 'Looks generic' or 'probably "
        "fine' is not enough.\n"
        "- NEEDS_FOLLOW_UP: plausible, but neither proven nor ruled out by this "
        "evidence. This is a normal, honest outcome; use it rather than guessing "
        "either way.\n\n"
        "Then calibrate severity. Rate the weakness the evidence proves, not the "
        "worst case it might lead to. Critical: unauthenticated code execution, "
        "full authentication bypass, or mass access to other users' data, with "
        "evidence. High: serious impact needing little more than a normal account "
        "or one plausible condition (e.g. account takeover, stored XSS reaching "
        "other users, SQL injection behind login). Medium: real but limited or "
        "conditional impact. Low: hardening gaps with minor direct impact. Info: "
        "observations with no direct security impact. Lower the rating for each "
        "assumption the impact depends on that the evidence doesn't show.\n\n"
        "Respond with only one JSON object, no prose and no markdown fences:\n"
        '{"verdict": "CONFIRMED" | "FALSE_POSITIVE" | "NEEDS_FOLLOW_UP", '
        '"reasoning": "<one to three sentences citing the specific evidence>", '
        '"blocking_control": "<for FALSE_POSITIVE: the control and where the evidence shows it; else empty>", '
        '"suggested_severity": "Critical" | "High" | "Medium" | "Low" | "Info", '
        '"severity_rationale": "<one sentence>", '
        '"next_step": "<one concrete step to prove impact or settle the question; empty for FALSE_POSITIVE>"}'
    )

    def __init__(self, provider="anthropic", api_key=None, model="claude-sonnet-5",
                 base_url=None, timeout=None):
        self.provider = provider
        self.api_key = api_key
        self.model = model
        # A local reasoning model doing CPU-bound chain-of-thought (e.g.
        # DeepSeek-R1 on a laptop with no dedicated GPU) is far slower than a
        # hosted API call -- 30s is enough for Anthropic but routinely times
        # out a local model mid-<think> block, which would surface as a
        # spurious UNVALIDATED verdict on every single finding.
        self.timeout = timeout if timeout is not None else (120 if provider == "ollama" else 30)
        if provider == "ollama":
            self.base_url = (base_url or self.OLLAMA_DEFAULT_BASE_URL).rstrip("/")
        elif provider == "groq":
            self.base_url = (base_url or self.GROQ_DEFAULT_BASE_URL).rstrip("/")
        else:
            self.base_url = base_url or self.ANTHROPIC_URL

    def _user_content(self, name, request_data, metric, severity):
        return (
            f"Vulnerability class: {name}\n"
            f"Reported severity: {severity}\n"
            f"Recorded evidence/metric: {metric}\n"
            f"Request/record that produced this evidence:\n{json.dumps(request_data, indent=2)}\n"
        )

    def _call_anthropic(self, user_content):
        payload = {
            "model": self.model,
            # Current Claude models think before answering by default, and
            # those tokens count against max_tokens: 400 could end the
            # response before the JSON verdict was written.
            "max_tokens": 4000,
            "system": self.SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": user_content}],
        }
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        resp = requests.post(self.base_url, headers=headers, json=payload, timeout=self.timeout)
        resp.raise_for_status()
        body = resp.json()
        if body.get("stop_reason") == "refusal":
            raise ValueError("the model declined to review this finding")
        # The first block can be a thinking block; the verdict is in the text.
        text = "".join(b.get("text", "") for b in body.get("content", []) if b.get("type") == "text")
        return text.strip()

    def _call_ollama(self, user_content):
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": self.SYSTEM_PROMPT},
                {"role": "user", "content": user_content},
            ],
            "stream": False,
            # num_predict gives a reasoning model (DeepSeek-R1) enough room
            # to think before answering -- too low truncates it mid-<think>
            # block, leaving no JSON object to extract at all.
            "options": {"temperature": 0, "num_predict": 1024},
        }
        # Ollama's OpenAI-compatible endpoint -- no API key needed for a
        # local instance.
        resp = requests.post(f"{self.base_url}/v1/chat/completions", json=payload, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"].strip()

    def _call_groq(self, user_content):
        payload = {
            "model": self.model,
            "temperature": 0,
            # max_completion_tokens (not the deprecated max_tokens) is what
            # actually bounds gpt-oss's output on Groq. This model reasons
            # before answering like DeepSeek-R1 -- those reasoning tokens
            # count against this budget, so 400 (enough for just a JSON
            # verdict) silently truncated mid-reasoning on real calls,
            # leaving no room for the JSON object at all (confirmed in
            # practice: two real findings came back with truncated/empty
            # output and an UNVALIDATED verdict as a result).
            "max_completion_tokens": 1024,
            "messages": [
                {"role": "system", "content": self.SYSTEM_PROMPT},
                {"role": "user", "content": user_content},
            ],
        }
        if "gpt-oss" in self.model:
            # Keep reasoning effort minimal and excluded from the response --
            # this is a quick classification, not a task that benefits from
            # deep deliberation, and skipping it leaves the whole budget
            # above for the actual JSON answer.
            payload["reasoning_effort"] = "low"
            payload["include_reasoning"] = False
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        resp = requests.post(f"{self.base_url}/chat/completions", headers=headers, json=payload, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"].strip()

    @staticmethod
    def _extract_json(text):
        """
        Parses the model's JSON verdict out of its raw text response.
        Smaller local models (unlike Claude) don't reliably follow "output
        ONLY JSON" -- they commonly wrap the object in a markdown fence, add
        a sentence of preamble/trailing commentary, or (reasoning models
        like DeepSeek-R1) prepend a whole <think>...</think> block of
        deliberation -- which can itself contain stray '{'/'}' characters,
        so it must be stripped BEFORE the brace-slicing fallback below, not
        left for that fallback to trip over. Try a straight parse first,
        then fall back to slicing out the first '{' .. last '}' span, which
        recovers the object in both of the other common cases.
        """
        text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass

        stripped = text.strip().strip("`")
        if stripped.lower().startswith("json"):
            stripped = stripped[4:].strip()
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass

        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            return json.loads(text[start:end + 1])
        raise ValueError(f"No JSON object found in model output: {text[:200]!r}")

    def validate(self, name, request_data, metric, severity):
        """
        Returns a dict with keys verdict (CONFIRMED / FALSE_POSITIVE /
        NEEDS_FOLLOW_UP, or UNVALIDATED on failure), reasoning,
        blocking_control, suggested_severity, severity_disputed,
        severity_rationale and next_step. Never raises --
        a failed call (bad key, network issue, rate limit, model unavailable,
        malformed model output) degrades to an "UNVALIDATED" verdict so a
        broken LLM call can't take down report generation for the whole scan,
        matching the fail-open-and-say-why discipline used elsewhere in Nyxel
        (e.g. Fairness Tester/Session Auditor skipping when there's no login
        form instead of erroring out).
        """
        user_content = self._user_content(name, request_data, metric, severity)
        try:
            if self.provider == "ollama":
                raw_text = self._call_ollama(user_content)
            elif self.provider == "groq":
                raw_text = self._call_groq(user_content)
            else:
                raw_text = self._call_anthropic(user_content)

            parsed = self._extract_json(raw_text)
            return self._normalize(parsed, severity)
        except Exception as e:
            return {
                "verdict": "UNVALIDATED",
                "reasoning": f"AI validation call failed, treat as unreviewed: {e}",
                "blocking_control": "",
                "suggested_severity": None,
                "severity_rationale": "",
                "next_step": "",
            }

    @classmethod
    def _normalize(cls, parsed, reported_severity):
        """Turns the model's JSON into a verdict dict, enforcing the rules the
        prompt states rather than trusting the model to follow them."""
        verdict = str(parsed.get("verdict", "")).strip().upper().replace(" ", "_")
        if verdict == "UNCERTAIN":  # older prompt's name for the same state
            verdict = "NEEDS_FOLLOW_UP"
        if verdict not in cls.VERDICTS:
            verdict = "NEEDS_FOLLOW_UP"
        reasoning = str(parsed.get("reasoning", "") or "")
        blocking_control = str(parsed.get("blocking_control", "") or "").strip()
        # A dismissal must name what makes it safe; without that it stays open.
        if verdict == "FALSE_POSITIVE" and not blocking_control:
            verdict = "NEEDS_FOLLOW_UP"
            reasoning = (reasoning + " (Marked as needing follow-up: no specific protecting "
                         "control was named, so it can't be ruled out.)").strip()
        suggested = str(parsed.get("suggested_severity", "") or "").strip().capitalize()
        if suggested not in cls.SEVERITIES:
            suggested = None
        reported = str(reported_severity or "").strip().capitalize()
        return {
            "verdict": verdict,
            "reasoning": reasoning,
            "blocking_control": blocking_control if verdict == "FALSE_POSITIVE" else "",
            "suggested_severity": suggested,
            # Shown in reports only when the reviewer disagrees; the scanner's
            # own severity is never silently rewritten.
            "severity_disputed": bool(suggested and reported in cls.SEVERITIES and suggested != reported),
            "severity_rationale": str(parsed.get("severity_rationale", "") or ""),
            "next_step": str(parsed.get("next_step", "") or "") if verdict != "FALSE_POSITIVE" else "",
        }
