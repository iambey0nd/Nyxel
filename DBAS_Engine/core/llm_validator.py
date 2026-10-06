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

    SYSTEM_PROMPT = (
        "You are a senior penetration tester performing quality review on findings "
        "produced by an automated scanner (Nyxel). For each finding you are given: "
        "the vulnerability class, the reported severity, the specific evidence/metric "
        "the scanner recorded, and the exact request that was sent to produce that "
        "evidence (for a SAST-style finding this is a file location and code snippet "
        "instead of an HTTP request -- the 'method' field tells you which). "
        "Judge ONLY from the evidence given whether this is a genuine, exploitable "
        "issue or a false positive (e.g. a generic/default response, a condition "
        "that doesn't actually indicate a bypass, or evidence too weak to support "
        "the claim). Do not assume facts not present in the evidence. "
        "Respond with ONLY a single JSON object and nothing else -- no prose before "
        "or after it, no markdown fences: "
        '{"verdict": "CONFIRMED" | "FALSE_POSITIVE" | "UNCERTAIN", '
        '"reasoning": "<one to three sentences citing the specific evidence>", '
        '"next_step": "<one concrete step to further exploit or prove impact, '
        'or empty string if FALSE_POSITIVE>"}'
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
            "max_tokens": 400,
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
        return resp.json()["content"][0]["text"].strip()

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
        Returns a dict with keys verdict/reasoning/next_step. Never raises --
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
            verdict = parsed.get("verdict", "UNCERTAIN")
            if verdict not in ("CONFIRMED", "FALSE_POSITIVE", "UNCERTAIN"):
                verdict = "UNCERTAIN"
            return {
                "verdict": verdict,
                "reasoning": parsed.get("reasoning", ""),
                "next_step": parsed.get("next_step", ""),
            }
        except Exception as e:
            return {
                "verdict": "UNVALIDATED",
                "reasoning": f"AI validation call failed, treat as unreviewed: {e}",
                "next_step": "",
            }
