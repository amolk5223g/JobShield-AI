"""Interactive Form-Walker Application Investigator Agent using async Playwright.

Safely walks multi-step job and internship application forms (bounded by MAX_STEPS = 4)
to uncover hidden registration/certificate fees, UPI/QR payment traps, and premature
sensitive data / credential requests while enforcing strict SSRF, ATS read-only, and
synthetic sandbox safety boundaries.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import logging
import re
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import urljoin, urlparse

from agents.schemas import (
    FormFieldInfo,
    FormWalkResult,
    FormWalkStep,
    PaymentIndicatorFinding,
    SensitiveDataFinding,
)
from agents.url_security import (
    ATS_DOMAINS,
    SSRFCheckResult,
    extract_host as _extract_host,
    is_ats_url,
    root_domain as _root_domain,
    validate_url_ssrf,
    validate_url_ssrf_async,
)

logger = logging.getLogger("jobshield.form_walker")

MAX_STEPS = 4
MAX_INVESTIGATION_SECONDS = 45.0
NAV_TIMEOUT_MS = 12000
ACTION_TIMEOUT_MS = 5000
MAX_REDIRECTS = 5
MAX_SCREENSHOT_BYTES = 450_000
MAX_BASE64_CHARS = 650_000

TEST_PERSONA: dict[str, str] = {
    "full_name": "Test Applicant",
    "email": "sandbox.check@example.com",
    "phone": "9000000000",
    "city": "Bengaluru, Karnataka",
    "college": "ABC Institute of Technology",
}

_AD_TRACKER_DOMAINS = (
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "google-analytics.com",
    "googletagmanager.com",
    "adservice.google.com",
    "connect.facebook.net",
    "ads-twitter.com",
    "hotjar.com",
    "mixpanel.com",
    "segment.io",
    "amplitude.com",
)

_PAYMENT_GATEWAY_DOMAINS = (
    "razorpay.com",
    "rzp.io",
    "payments.cashfree.com",
    "cashfree.com",
    "instamojo.com",
    "paytm.me",
    "checkout.stripe.com",
    "stripe.com",
    "paypal.me",
    "paypal.com",
    "phonepe.com",
)

__all__ = [
    "ATS_DOMAINS",
    "FormWalkerAgent",
    "MAX_STEPS",
    "SSRFCheckResult",
    "TEST_PERSONA",
    "is_ats_url",
    "validate_url_ssrf",
    "validate_url_ssrf_async",
]


# ---------------------------------------------------------------------------
# Payment, Sensitive Data, Progression & Blocker Patterns
# ---------------------------------------------------------------------------

_NEGATION_PREFIX_RE = re.compile(
    r"(?:\bno\b|\bzero\b|\bwithout\b|\bnever\b|\bfree\s+of\b|\bnot\s+(?:require|charge|applicable)\b|\bwaived\b|₹\s*0\b|\$\s*0\b|rs\.?\s*0\b|inr\s*0\b)\s*[:\-]?\s*$",
    re.IGNORECASE,
)
_NEGATION_SUFFIX_RE = re.compile(
    r"^\s*[:\-]?\s*(?:₹\s*0\b|\$\s*0\b|rs\.?\s*0\b|inr\s*0\b|0\b|none\b|free\b|waived\b|not\s+required\b|nil\b)",
    re.IGNORECASE,
)

_PAYMENT_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "CERTIFICATE_FEE",
        "Certificate fee",
        re.compile(
            r"(?:(?:certificate|certification|completion\s+certificate)\s+(?:fee|fees|charge|charges|cost|payment)"
            r"|pay\s+(?:rs\.?|inr|₹|\$|usd)?\s*[\d,]{1,8}\s+(?:for|to\s+(?:get|receive|unlock|download|claim))\s+(?:your\s+)?(?:[\w\s]{0,25})?certificate"
            r"|(?:get|receive|unlock|download|claim)\s+(?:your\s+)?(?:[\w\s]{0,25})?certificate[^\n.]{0,55}(?:pay|fee|charges?|₹|rs\.?|inr|\$))",
            re.IGNORECASE,
        ),
    ),
    (
        "SECURITY_DEPOSIT",
        "Security deposit",
        re.compile(
            r"(?:security|refundable|caution|laptop|equipment|joining)\s+deposit",
            re.IGNORECASE,
        ),
    ),
    (
        "TRAINING_FEE",
        "Training or internship fee",
        re.compile(
            r"(?:training|internship|course|kit|material|program|mentorship)\s+(?:fee|fees|charge|charges|cost)",
            re.IGNORECASE,
        ),
    ),
    (
        "REGISTRATION_FEE",
        "Registration or application fee",
        re.compile(
            r"(?:(?:registration|application|enrollment|onboarding|processing|verification|slot\s*booking|seat\s*booking)\s+(?:fee|fees|charge|charges|cost)"
            r"|(?:mandatory|one[- ]time)\s+(?:payment|fee|charges?))",
            re.IGNORECASE,
        ),
    ),
    (
        "UPI_PAYMENT",
        "UPI payment request",
        re.compile(
            r"(?:upi://pay"
            r"|[a-z0-9._\-]{2,}@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|paytm|ibl|axl|upi)\b"
            r"|\bupi\s*(?:id|payment|transfer|handle|link|qr)\b"
            r"|\b(?:pay|transfer|send)\s+(?:via|using|through|on|to)\s+(?:upi|gpay|google\s*pay|phonepe|paytm|bhim)\b"
            r"|\b(?:gpay|google\s*pay|phonepe|paytm)\s+(?:payment|number|qr|id)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "QR_PAYMENT",
        "QR-code payment instructions",
        re.compile(
            r"(?:scan\s*(?:and|&|to)?\s*pay|qr\s*code\s*(?:payment|to\s+pay|below)|pay\s*(?:via|using|through)\s*qr|scan\s+(?:the\s+)?qr)",
            re.IGNORECASE,
        ),
    ),
    (
        "PAYMENT_GATEWAY",
        "Payment confirmation / gateway requirement",
        re.compile(
            r"(?:pay\s+to\s+submit|pay\s*(?:&|and)\s*submit|pay\s+now|complete\s+payment|payment\s+gateway"
            r"|payment\s+confirmation|upload\s+payment\s+(?:screenshot|proof|receipt)|transaction\s+id|utr\s+(?:number|id|no)"
            r"|(?:pay|transfer|deposit|send)\s+(?:a\s+fee\s+of\s+)?(?:rs\.?|inr|₹|\$|usd)\s*[\d,]{2,8})",
            re.IGNORECASE,
        ),
    ),
]

_AMOUNT_RE = re.compile(
    r"(?:(₹|rs\.?|inr|\$|usd|eur|€|£)\s*([\d,]{1,8}(?:\.\d{1,2})?)|([\d,]{1,8}(?:\.\d{1,2})?)\s*(rs\.?|inr|usd))",
    re.IGNORECASE,
)

_CRITICAL_SENSITIVE_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "OTP",
        "One-Time Password (OTP)",
        "Collects an OTP / verification code inside a job application form, a common credential-hijacking tactic.",
        re.compile(r"(?:\botp\b|one[- ]time\s+password|enter\s+(?:the\s+)?(?:sms|email|bank)\s+verification\s+code)", re.IGNORECASE),
    ),
    (
        "PASSWORD",
        "Account / Banking Password or PIN",
        "Requests passwords or secret PINs inside an application form, presenting severe account takeover risk.",
        re.compile(r"(?:\b(?:netbanking|email|account|login|upi|atm)\s+(?:password|pin)\b|\bmpin\b|\bpassword\b)", re.IGNORECASE),
    ),
    (
        "BANK_OR_CARD",
        "Bank account or payment card credentials",
        "Requests bank account numbers, IFSC, debit/credit card numbers, or CVV during application.",
        re.compile(
            r"(?:\b(?:bank\s+account(?:\s+number|\s+no\.?|\s+details)?|ifsc(?:\s+code)?|routing\s+number|iban|swift\s+code"
            r"|(?:debit|credit|atm|payment|bank)\s+card(?:\s+number|\s+no\.?|\s+details|\s+expiry)?"
            r"|(?<!pan\s)(?<!aadhaar\s)(?<!aadhar\s)(?<!id\s)(?<!identity\s)(?<!student\s)(?<!voter\s)(?<!ration\s)\bcard\s+(?:number|no\.?|expiry|pin)"
            r"|cvv|cvc)\b)",
            re.IGNORECASE,
        ),
    ),
]

_PRIVACY_SENSITIVE_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    (
        "AADHAAR",
        "Aadhaar Number",
        "high",
        "Requests national biometric ID (Aadhaar) during initial application, creating identity theft and KYC misuse risk.",
        re.compile(r"(?:\baadhaar\b|\baadhar\b|\buidai\b)", re.IGNORECASE),
    ),
    (
        "PAN",
        "PAN Card / Tax ID",
        "high",
        "Requests PAN details before formal hiring/payroll onboarding, exposing sensitive tax identity information.",
        re.compile(r"(?:\bpan\s*(?:card|number|no\.?|details|id)\b|^pan$)", re.IGNORECASE),
    ),
    (
        "UPI_ID",
        "Applicant UPI ID",
        "high",
        "Requests applicant UPI ID during application, which scammers can abuse via fraudulent UPI collect requests.",
        re.compile(r"(?:your\s+upi\s*id|\bupi\s*id\b|\bvpa\b)", re.IGNORECASE),
    ),
    (
        "GOVT_ID",
        "Government Identity Document",
        "high",
        "Requests passport, SSN, or driver's license details prematurely prior to verified employment.",
        re.compile(r"(?:\bpassport\s*(?:number|no\.?|copy|details)\b|\bssn\b|social\s+security\s+(?:number|no)|driving\s+licen[cs]e)", re.IGNORECASE),
    ),
]

_NEXT_BUTTON_ALLOW_RE = re.compile(
    r"^(?:next(?:\s+step|\s+page)?|continue|proceed|save\s*(?:&|and)\s*continue|go\s+to\s+next|ok|start)$",
    re.IGNORECASE,
)
_NEXT_BUTTON_CONTAINS_RE = re.compile(
    r"\b(?:next|continue|proceed|save\s*(?:&|and)\s*continue)\b",
    re.IGNORECASE,
)
_BLOCKED_ACTION_RE = re.compile(
    r"\b(?:submit|final\s*submit|send\s*application|apply\s*now|complete\s*registration|pay\s*now|confirm\s*payment|proceed\s*to\s*pay|make\s*payment|checkout|donate|buy|sign\s*in|log\s*in|create\s*account)\b",
    re.IGNORECASE,
)
_FINAL_SUBMIT_RE = re.compile(
    r"\b(?:submit(?:\s+application)?|final\s*submit|send\s*application|complete\s*registration|finish\s*application)\b",
    re.IGNORECASE,
)

_LEGAL_OR_SENSITIVE_FIELD_RE = re.compile(
    r"(?:terms|condition|agree|consent|declaration|privacy|policy|acknowledge|authorize|confirm|aadhaar|aadhar|pan\b|passport|ssn|otp|password|pin\b|cvv|card|bank|ifsc|upi|resume|cv\b|upload|document|certificate|photo|eligible|eligibility|visa|authorization|cgpa|gpa|percentage|marks|graduation)",
    re.IGNORECASE,
)


_DOM_EXTRACT_JS = r"""
() => {
  const isVisible = (el) => {
    if (!el) return false;
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const style = window.getComputedStyle(cur);
      if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
        return false;
      }
      if (cur.hasAttribute('hidden') || cur.getAttribute('aria-hidden') === 'true') {
        return false;
      }
      cur = cur.parentElement;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };

  // Clear previous temporary markers
  document.querySelectorAll('[data-jobshield-idx]').forEach((el) => el.removeAttribute('data-jobshield-idx'));
  let nextIdx = 1;
  const stamp = (el) => {
    const idx = nextIdx++;
    el.setAttribute('data-jobshield-idx', String(idx));
    return idx;
  };

  const clean = (s) => (s || '').replace(/\s+/g, ' ').trim();

  const headings = [];
  const seenH = new Set();
  document.querySelectorAll('h1, h2, h3, [role="heading"], legend').forEach((el) => {
    if (!isVisible(el)) return;
    const t = clean(el.innerText || el.textContent);
    if (t && t.length <= 200 && !seenH.has(t)) {
      seenH.add(t);
      headings.push(t);
    }
  });

  const instructions = [];
  const seenI = new Set();
  document.querySelectorAll('p, .description, .help-text, .subtitle, [role="note"], .freebirdFormviewerViewHeaderDescription').forEach((el) => {
    if (!isVisible(el)) return;
    const t = clean(el.innerText || el.textContent);
    if (t && t.length >= 6 && t.length <= 500 && !seenI.has(t)) {
      seenI.add(t);
      instructions.push(t);
    }
  });

  const links = [];
  document.querySelectorAll('a[href]').forEach((a) => {
    if (!isVisible(a)) return;
    const href = a.getAttribute('href') || '';
    const text = clean(a.innerText || a.textContent || a.getAttribute('aria-label'));
    if (href) links.push({ text: text.slice(0, 120), href: href.slice(0, 400) });
  });

  const images_meta = [];
  document.querySelectorAll('img, svg, canvas').forEach((el) => {
    if (!isVisible(el)) return;
    const alt = clean(el.getAttribute('alt'));
    const title = clean(el.getAttribute('title'));
    const src = clean(el.getAttribute('src'));
    const id = clean(el.id);
    const cls = clean(typeof el.className === 'string' ? el.className : '');
    const aria = clean(el.getAttribute('aria-label'));
    const parentText = clean(el.parentElement ? (el.parentElement.innerText || '') : '').slice(0, 140);
    if (alt || title || src || id || cls || aria || /qr|scan|upi|pay/i.test(parentText)) {
      images_meta.push({
        tag: el.tagName.toLowerCase(),
        alt, title, src: src.slice(0, 260), id, className: cls, ariaLabel: aria, parentText
      });
    }
  });

  const findLabel = (el) => {
    const ariaLabel = clean(el.getAttribute('aria-label'));
    if (ariaLabel) return ariaLabel;
    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      const parts = labelledBy.split(/\s+/).map((id) => {
        const ref = document.getElementById(id);
        return ref ? clean(ref.innerText || ref.textContent) : '';
      }).filter(Boolean);
      if (parts.length) return parts.join(' ');
    }
    if (el.id) {
      try {
        const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
        if (lbl) {
          const t = clean(lbl.innerText || lbl.textContent);
          if (t) return t;
        }
      } catch (_) {}
    }
    const parentLabel = el.closest('label');
    if (parentLabel) {
      const clone = parentLabel.cloneNode(true);
      clone.querySelectorAll('input, select, textarea').forEach((x) => x.remove());
      const t = clean(clone.innerText || clone.textContent);
      if (t) return t;
    }
    // Google Forms / Typeform / Fieldset question block lookup
    const listItem = el.closest('[role="listitem"], [data-qa*="question"], .form-group, .field, fieldset');
    if (listItem) {
      const qTitle = listItem.querySelector('[role="heading"], .M7eMe, legend, label, [data-qa*="block-title"], .question-title');
      if (qTitle && qTitle !== el) {
        const t = clean(qTitle.innerText || qTitle.textContent);
        if (t) return t;
      }
    }
    let prev = el.previousElementSibling;
    if (prev && ['LABEL', 'SPAN', 'DIV', 'P', 'STRONG'].includes(prev.tagName)) {
      const t = clean(prev.innerText || prev.textContent);
      if (t && t.length <= 140) return t;
    }
    return clean(el.getAttribute('placeholder')) || clean(el.getAttribute('name')) || clean(el.id) || '';
  };

  const fields = [];
  const radioGroupsSeen = new Set();

  document.querySelectorAll('input, textarea, select').forEach((el) => {
    const tag = el.tagName.toLowerCase();
    const type = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : tag;
    if (['hidden', 'submit', 'button', 'reset', 'image'].includes(type)) return;
    if (!isVisible(el)) return;

    if (type === 'radio' || type === 'checkbox') {
      const groupName = el.getAttribute('name') || '';
      if (type === 'radio' && groupName) {
        if (radioGroupsSeen.has(groupName)) return;
        radioGroupsSeen.add(groupName);
        const groupInputs = Array.from(document.querySelectorAll(`input[type="radio"][name="${CSS.escape(groupName)}"]`)).filter(isVisible);
        const options = groupInputs.map((r) => {
          const lbl = r.closest('label') || (r.id ? document.querySelector(`label[for="${CSS.escape(r.id)}"]`) : null);
          return clean(lbl ? (lbl.innerText || lbl.textContent) : (r.value || ''));
        }).filter(Boolean);
        const fs = el.closest('fieldset, [role="listitem"], .form-group, .field');
        const qHead = fs ? fs.querySelector('legend, [role="heading"], .M7eMe, label.group-label, p') : null;
        const label = clean(qHead ? (qHead.innerText || qHead.textContent) : '') || groupName;
        const firstIdx = stamp(el);
        fields.push({
          idx: firstIdx,
          tag,
          type: 'radio',
          name: groupName,
          id: el.id || '',
          label,
          placeholder: '',
          required: groupInputs.some((r) => r.required || r.getAttribute('aria-required') === 'true'),
          options,
          optionIdxs: groupInputs.map((r) => ({ idx: r === el ? firstIdx : stamp(r), label: clean((r.closest('label')?.innerText) || r.value || '') }))
        });
        return;
      }
    }

    const idx = stamp(el);
    const label = findLabel(el);
    let options = [];
    if (tag === 'select') {
      options = Array.from(el.options).map((o) => clean(o.textContent)).filter(Boolean);
    }
    const req = Boolean(el.required || el.getAttribute('aria-required') === 'true' || label.includes('*'));
    fields.push({
      idx,
      tag,
      type,
      name: el.getAttribute('name') || '',
      id: el.id || '',
      label: label.replace(/\s*\*\s*$/, '').trim(),
      placeholder: clean(el.getAttribute('placeholder')),
      autocomplete: clean(el.getAttribute('autocomplete')),
      required: req,
      options,
      value: tag === 'select' ? (el.value || '') : (type === 'checkbox' ? Boolean(el.checked) : (el.value || ''))
    });
  });

  // Google Forms / Typeform ARIA radiogroups when native input isn't visible
  document.querySelectorAll('[role="radiogroup"]').forEach((rg) => {
    if (!isVisible(rg)) return;
    if (rg.querySelector('input[type="radio"]')) return;
    const listItem = rg.closest('[role="listitem"], [data-qa*="question"]') || rg.parentElement;
    const qTitle = listItem ? listItem.querySelector('[role="heading"], .M7eMe, [data-qa*="block-title"]') : null;
    const label = clean(rg.getAttribute('aria-label') || (qTitle ? qTitle.innerText : ''));
    const radios = Array.from(rg.querySelectorAll('[role="radio"]')).filter(isVisible);
    const optionIdxs = radios.map((r) => ({
      idx: stamp(r),
      label: clean(r.getAttribute('data-value') || r.getAttribute('aria-label') || r.innerText)
    }));
    fields.push({
      idx: optionIdxs[0]?.idx || stamp(rg),
      tag: 'aria-radiogroup',
      type: 'radio',
      name: '',
      id: rg.id || '',
      label,
      placeholder: '',
      required: rg.getAttribute('aria-required') === 'true',
      options: optionIdxs.map((o) => o.label).filter(Boolean),
      optionIdxs
    });
  });

  const buttons = [];
  const seenBtnEls = new Set();
  document.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"], a[role="button"], a.btn').forEach((btn) => {
    if (!isVisible(btn) || seenBtnEls.has(btn)) return;
    seenBtnEls.add(btn);
    const role = (btn.getAttribute('role') || '').toLowerCase();
    if (role === 'radio' || role === 'checkbox') return;
    const text = clean(btn.innerText || btn.value || btn.getAttribute('aria-label') || btn.textContent);
    if (!text || text.length > 90) return;
    const idx = stamp(btn);
    buttons.push({
      idx,
      text,
      tag: btn.tagName.toLowerCase(),
      type: (btn.getAttribute('type') || '').toLowerCase(),
      disabled: Boolean(btn.disabled || btn.getAttribute('aria-disabled') === 'true'),
      href: btn.getAttribute('href') || ''
    });
  });

  const captchaWidgets = document.querySelectorAll(
    'iframe[src*="recaptcha" i], iframe[src*="hcaptcha" i], iframe[src*="turnstile" i], .g-recaptcha, .h-captcha, .cf-turnstile'
  );
  let visibleCaptchaCount = 0;
  captchaWidgets.forEach((c) => {
    if (isVisible(c)) visibleCaptchaCount += 1;
  });

  const visibleText = (document.body ? (document.body.innerText || document.body.textContent || '') : '')
    .replace(/\r/g, '')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  return {
    page_url: window.location.href,
    page_title: document.title || '',
    headings,
    instructions,
    visible_text: visibleText.slice(0, 12000),
    links: links.slice(0, 60),
    images_meta: images_meta.slice(0, 40),
    fields,
    buttons,
    visible_captcha_count: visibleCaptchaCount
  };
}
"""


def _has_negation_near(text: str, start: int, end: int) -> bool:
    prefix = text[max(0, start - 38) : start]
    suffix = text[end : min(len(text), end + 28)]
    return bool(_NEGATION_PREFIX_RE.search(prefix) or _NEGATION_SUFFIX_RE.search(suffix))


def _extract_amount(text: str) -> tuple[Optional[str], Optional[float], Optional[str]]:
    if not text:
        return None, None, None
    for m in _AMOUNT_RE.finditer(text):
        cur = m.group(1) or m.group(4) or ""
        num_raw = m.group(2) or m.group(3) or ""
        try:
            val = float(num_raw.replace(",", ""))
        except ValueError:
            continue
        if val <= 0:
            continue
        cur_clean = cur.strip()
        if cur_clean == "₹":
            display = f"₹{num_raw}"
            currency = "INR"
        elif cur_clean.lower() in ("rs", "rs.", "inr"):
            display = f"INR {num_raw}"
            currency = "INR"
        elif cur_clean == "$":
            display = f"${num_raw}"
            currency = "USD"
        elif cur_clean.lower() == "usd":
            display = f"USD {num_raw}"
            currency = "USD"
        elif cur_clean in ("€", "£"):
            display = f"{cur_clean}{num_raw}"
            currency = "EUR" if cur_clean == "€" else "GBP"
        else:
            display = f"{cur_clean} {num_raw}".strip()
            currency = cur_clean.upper() or None
        return display, val, currency
    return None, None, None


def _extract_evidence_snippet(text: str, start: int, end: int) -> str:
    left = max(text.rfind("\n", 0, start), text.rfind(". ", 0, start))
    right_nl = text.find("\n", end)
    right_dot = text.find(". ", end)
    candidates = [x for x in (right_nl, right_dot) if x != -1]
    right = min(candidates) if candidates else len(text)
    snippet = text[left + 1 : right].strip(" \t\n.-:")
    if len(snippet) < 8:
        snippet = text[max(0, start - 45) : min(len(text), end + 85)].strip()
    return re.sub(r"\s+", " ", snippet)[:220]


def _classify_field_persona_key(field: dict[str, Any]) -> Optional[str]:
    """Return TEST_PERSONA key if field is clearly a benign basic profile field, else None."""
    label = (field.get("label") or "").strip()
    placeholder = (field.get("placeholder") or "").strip()
    name = (field.get("name") or "").strip()
    ftype = (field.get("type") or "").lower()
    combined = f"{label} {placeholder} {name}".lower()

    if ftype in ("file", "password", "hidden"):
        return None
    if _LEGAL_OR_SENSITIVE_FIELD_RE.search(combined):
        return None

    if ftype == "email" or re.search(r"\b(?:e-?mail|email\s*address)\b", combined):
        return "email"
    if ftype == "tel" or re.search(r"\b(?:phone|mobile|contact\s*(?:no|number)|whatsapp\s*(?:no|number))\b", combined):
        return "phone"
    if re.search(r"\b(?:college|university|institute|institution|school|campus)\b", combined):
        return "college"
    if re.search(r"\b(?:city|town|location|current\s+city)\b", combined):
        return "city"
    if re.search(r"\b(?:full\s+name|your\s+name|applicant\s+name|candidate\s+name|^name$)\b", combined):
        return "full_name"
    if re.search(r"\bfirst\s+name\b", combined):
        return "first_name"
    if re.search(r"\blast\s+name\b", combined):
        return "last_name"
    return None


def _is_safe_preference_choice_field(field: dict[str, Any]) -> bool:
    combined = f"{field.get('label', '')} {field.get('name', '')}".lower()
    if _LEGAL_OR_SENSITIVE_FIELD_RE.search(combined):
        return False
    return bool(
        re.search(
            r"\b(?:role|track|domain|department|stream|position|internship\s+type|mode|work\s+mode|availability|preferred|source|how\s+did\s+you\s+hear)\b",
            combined,
        )
    )


def _detect_blocker(snapshot: dict[str, Any], http_status: Optional[int]) -> Optional[tuple[str, str]]:
    """Detect CAPTCHA, anti-bot walls, or external login walls."""
    url = (snapshot.get("page_url") or "").lower()
    text = snapshot.get("visible_text") or ""
    tl = text.lower()
    fields = snapshot.get("fields") or []
    buttons = snapshot.get("buttons") or []
    captcha_widgets = int(snapshot.get("visible_captcha_count") or 0)

    if http_status in (403, 429) and not fields:
        return "blocked", f"Website returned HTTP {http_status} restricting automated inspection."

    if any(
        marker in tl
        for marker in (
            "checking your browser before accessing",
            "attention required! | cloudflare",
            "verify you are human",
            "please complete the security check",
            "i'm not a robot",
            "enter the captcha",
            "solve the captcha",
        )
    ):
        return "blocked", "CAPTCHA or anti-bot verification challenge detected; automated inspection stopped."

    if captcha_widgets > 0 and len(fields) == 0:
        return "blocked", "Visible CAPTCHA widget is blocking access to the application form."

    if captcha_widgets > 0 and any(
        re.search(r"\bcaptcha\b|\brecaptcha\b|\bturnstile\b", (b.get("text") or "").lower())
        for b in buttons
    ):
        return "blocked", "CAPTCHA verification required before form progression."

    # External OAuth / pure login wall detection
    login_hosts = ("accounts.google.com", "login.microsoftonline.com", "auth0.com", "okta.com")
    is_login_host = any(h in url for h in login_hosts)
    has_password = any((f.get("type") or "").lower() == "password" for f in fields)
    has_login_heading = any(
        re.search(r"^(?:sign\s*in|log\s*in|login|account\s+sign\s+in)$", (h or "").strip(), re.IGNORECASE)
        for h in (snapshot.get("headings") or [])
    )
    has_app_context = any(
        w in tl for w in ("internship", "stipend", "applicant", "college", "registration fee", "certificate fee", "aadhaar", "upi")
    )
    if is_login_host or (has_password and has_login_heading and len(fields) <= 2 and not has_app_context):
        return "blocked", "Application requires user login/authentication; automated inspection stopped safely."

    if not text.strip() and not fields and not buttons:
        return "unsupported", "Page rendered no inspectable text or form elements."

    return None


@dataclass
class _StepAnalysis:
    payment_findings: list[PaymentIndicatorFinding]
    sensitive_findings: list[SensitiveDataFinding]
    fake_certificate_offer: bool
    immediate_stop: bool
    stop_reason: Optional[str]
    risk_type: Optional[str]
    risk_details: Optional[str]
    evidence_text: Optional[str]
    amount_text: Optional[str]
    amount_value: Optional[float]


def _analyze_step_snapshot(snapshot: dict[str, Any], step_number: int) -> _StepAnalysis:
    visible_text = snapshot.get("visible_text") or ""
    headings = snapshot.get("headings") or []
    instructions = snapshot.get("instructions") or []
    links = snapshot.get("links") or []
    images_meta = snapshot.get("images_meta") or []
    fields = snapshot.get("fields") or []

    # Build combined inspectable lines without bloated duplication
    extra_parts: list[str] = []
    for f in fields:
        lbl = (f.get("label") or "").strip()
        ph = (f.get("placeholder") or "").strip()
        opts = ", ".join(f.get("options") or [])
        line = " ".join(p for p in (lbl, ph, opts) if p)
        if line and line not in visible_text:
            extra_parts.append(line)
    for lnk in links:
        href = lnk.get("href") or ""
        if any(pg in href.lower() for pg in _PAYMENT_GATEWAY_DOMAINS) or href.lower().startswith("upi://"):
            extra_parts.append(f"{lnk.get('text', '')} ({href})".strip())

    corpus = "\n".join([visible_text, *extra_parts]).strip()

    payment_findings: list[PaymentIndicatorFinding] = []
    seen_pay_keys: set[str] = set()

    for ind_type, label, pattern in _PAYMENT_RULES:
        for m in pattern.finditer(corpus):
            if _has_negation_near(corpus, m.start(), m.end()):
                continue
            snippet = _extract_evidence_snippet(corpus, m.start(), m.end())
            # Also search a slightly wider line window for fee amount
            win = corpus[max(0, m.start() - 40) : min(len(corpus), m.end() + 90)]
            amt_text, amt_val, currency = _extract_amount(snippet)
            if not amt_text:
                amt_text, amt_val, currency = _extract_amount(win)
            if ind_type not in seen_pay_keys:
                seen_pay_keys.add(ind_type)
                payment_findings.append(
                    PaymentIndicatorFinding(
                        indicator_type=ind_type,
                        label=label,
                        amount_text=amt_text,
                        amount_value=amt_val,
                        currency=currency,
                        evidence=snippet,
                        step_number=step_number,
                    )
                )
            else:
                # Update amount if previously missing on same indicator type
                existing = next(p for p in payment_findings if p.indicator_type == ind_type)
                if not existing.amount_text and amt_text:
                    existing.amount_text = amt_text
                    existing.amount_value = amt_val
                    existing.currency = currency
                    existing.evidence = snippet

    # Check QR image hints in DOM metadata
    if "QR_PAYMENT" not in seen_pay_keys:
        corpus_lower = corpus.lower()
        has_pay_context = any(
            kw in corpus_lower
            for kw in ("pay", "upi", "fee", "deposit", "₹", "rs.", "inr", "scan", "gpay", "phonepe", "paytm")
        )
        for im in images_meta:
            meta_blob = " ".join(
                str(im.get(k) or "") for k in ("alt", "title", "src", "id", "className", "ariaLabel", "parentText")
            ).lower()
            if ("qr" in meta_blob or "upi" in meta_blob) and (has_pay_context or "pay" in meta_blob or "upi" in meta_blob):
                seen_pay_keys.add("QR_PAYMENT")
                ev = im.get("parentText") or im.get("alt") or im.get("title") or "QR code payment image detected"
                amt_text, amt_val, currency = _extract_amount(ev + " " + corpus[:400])
                payment_findings.append(
                    PaymentIndicatorFinding(
                        indicator_type="QR_PAYMENT",
                        label="QR-code payment instructions",
                        amount_text=amt_text,
                        amount_value=amt_val,
                        currency=currency,
                        evidence=ev[:220],
                        step_number=step_number,
                    )
                )
                break

    # Check payment gateway external links
    if "PAYMENT_GATEWAY" not in seen_pay_keys:
        for lnk in links:
            href_l = (lnk.get("href") or "").lower()
            if any(pg in href_l for pg in _PAYMENT_GATEWAY_DOMAINS) or href_l.startswith("upi://"):
                seen_pay_keys.add("PAYMENT_GATEWAY")
                ev = f"External payment link: {lnk.get('text') or href_l} ({lnk.get('href')})"
                payment_findings.append(
                    PaymentIndicatorFinding(
                        indicator_type="PAYMENT_GATEWAY",
                        label="External payment gateway link",
                        evidence=ev[:220],
                        step_number=step_number,
                    )
                )
                break

    # Sensitive information detection across fields + visible text
    sensitive_findings: list[SensitiveDataFinding] = []
    seen_sens_cats: set[str] = set()

    # Check individual fields first for high precision
    for f in fields:
        f_type = (f.get("type") or "").lower()
        f_blob = " ".join(
            str(f.get(k) or "") for k in ("label", "placeholder", "name", "id")
        ).strip()

        if f_type == "password" and "PASSWORD" not in seen_sens_cats:
            seen_sens_cats.add("PASSWORD")
            sensitive_findings.append(
                SensitiveDataFinding(
                    category="PASSWORD",
                    label="Password field",
                    severity="critical",
                    reason="Collects a password input inside an application form.",
                    evidence=f"Form field: {f.get('label') or 'Password'} (type=password)",
                    step_number=step_number,
                )
            )
            continue

        for cat, lbl, reason, rx in _CRITICAL_SENSITIVE_RULES:
            if cat not in seen_sens_cats and rx.search(f_blob):
                seen_sens_cats.add(cat)
                sensitive_findings.append(
                    SensitiveDataFinding(
                        category=cat,
                        label=lbl,
                        severity="critical",
                        reason=reason,
                        evidence=f"Form field: {f.get('label') or f_blob[:120]}",
                        step_number=step_number,
                    )
                )

        for cat, lbl, sev, reason, rx in _PRIVACY_SENSITIVE_RULES:
            if cat not in seen_sens_cats and rx.search(f_blob):
                seen_sens_cats.add(cat)
                sensitive_findings.append(
                    SensitiveDataFinding(
                        category=cat,
                        label=lbl,
                        severity=sev,  # type: ignore[arg-type]
                        reason=reason,
                        evidence=f"Form field: {f.get('label') or f_blob[:120]}",
                        step_number=step_number,
                    )
                )

    # Also scan page text/instructions for sensitive credential prompts
    for cat, lbl, reason, rx in _CRITICAL_SENSITIVE_RULES:
        if cat in seen_sens_cats:
            continue
        m = rx.search(corpus)
        if m and not _has_negation_near(corpus, m.start(), m.end()):
            seen_sens_cats.add(cat)
            sensitive_findings.append(
                SensitiveDataFinding(
                    category=cat,
                    label=lbl,
                    severity="critical",
                    reason=reason,
                    evidence=_extract_evidence_snippet(corpus, m.start(), m.end()),
                    step_number=step_number,
                )
            )

    for cat, lbl, sev, reason, rx in _PRIVACY_SENSITIVE_RULES:
        if cat in seen_sens_cats:
            continue
        m = rx.search(corpus)
        if m and not _has_negation_near(corpus, m.start(), m.end()):
            # For UPI_ID in text, avoid duplicating if UPI_PAYMENT already recorded
            if cat == "UPI_ID" and "UPI_PAYMENT" in seen_pay_keys:
                continue
            seen_sens_cats.add(cat)
            sensitive_findings.append(
                SensitiveDataFinding(
                    category=cat,
                    label=lbl,
                    severity=sev,  # type: ignore[arg-type]
                    reason=reason,
                    evidence=_extract_evidence_snippet(corpus, m.start(), m.end()),
                    step_number=step_number,
                )
            )

    fake_cert = bool(
        "CERTIFICATE_FEE" in seen_pay_keys
        or re.search(
            r"(?:paid|buy|purchase|guaranteed)\s+(?:internship\s+)?certificate|certificate\s+(?:fee|charge)",
            corpus,
            re.IGNORECASE,
        )
    )

    # Immediate Stop Conditions (Step 2)
    immediate_stop = False
    stop_reason: Optional[str] = None
    risk_type: Optional[str] = None
    risk_details: Optional[str] = None
    evidence_text: Optional[str] = None
    best_amount_text: Optional[str] = None
    best_amount_val: Optional[float] = None

    for pf in payment_findings:
        if pf.amount_text and not best_amount_text:
            best_amount_text = pf.amount_text
            best_amount_val = pf.amount_value
        if pf.amount_value is not None:
            if best_amount_val is None or pf.amount_value > best_amount_val:
                best_amount_val = pf.amount_value
                best_amount_text = pf.amount_text

    if payment_findings:
        immediate_stop = True
        primary_pay = payment_findings[0]
        risk_type = primary_pay.indicator_type
        amt_prefix = f"{best_amount_text} " if best_amount_text else ""
        risk_details = f"{amt_prefix}{primary_pay.label.lower()} requested".strip()
        risk_details = risk_details[0].upper() + risk_details[1:]
        evidence_text = primary_pay.evidence
        stop_reason = f"Immediate stop: {primary_pay.label} detected on Step {step_number}."
    else:
        critical_sens = [s for s in sensitive_findings if s.severity == "critical"]
        if critical_sens:
            immediate_stop = True
            primary_sens = critical_sens[0]
            risk_type = f"{primary_sens.category}_COLLECTION"
            risk_details = f"{primary_sens.label} requested inside application form"
            evidence_text = primary_sens.evidence
            stop_reason = f"Immediate stop: {primary_sens.label} collection detected on Step {step_number}."

    return _StepAnalysis(
        payment_findings=payment_findings,
        sensitive_findings=sensitive_findings,
        fake_certificate_offer=fake_cert,
        immediate_stop=immediate_stop,
        stop_reason=stop_reason,
        risk_type=risk_type,
        risk_details=risk_details,
        evidence_text=evidence_text,
        amount_text=best_amount_text,
        amount_value=best_amount_val,
    )


def _summarize_step(snapshot: dict[str, Any], analysis: _StepAnalysis, step_number: int) -> str:
    headings = [h for h in (snapshot.get("headings") or []) if len(h) >= 3]
    title = (snapshot.get("page_title") or "").strip()
    if analysis.payment_findings:
        primary = analysis.payment_findings[0]
        if headings:
            return f"{headings[0]} — {primary.label}"[:140]
        return f"Step {step_number}: {primary.label}"
    if headings:
        return headings[0][:140]
    if title:
        return title[:140]
    field_labels = [f.get("label") for f in (snapshot.get("fields") or []) if f.get("label")]
    if field_labels:
        return f"Application Step {step_number} ({', '.join(field_labels[:3])})"[:140]
    return f"Application Step {step_number}"


def _select_navigation_controls(buttons: list[dict[str, Any]]) -> tuple[Optional[dict[str, Any]], Optional[dict[str, Any]]]:
    """Return (next_button, final_submit_button) avoiding blocked/submit actions."""
    next_btn: Optional[dict[str, Any]] = None
    submit_btn: Optional[dict[str, Any]] = None

    for btn in buttons:
        if btn.get("disabled"):
            continue
        txt = (btn.get("text") or "").strip()
        if not txt:
            continue
        if _FINAL_SUBMIT_RE.search(txt):
            if submit_btn is None:
                submit_btn = btn
            continue
        if _BLOCKED_ACTION_RE.search(txt):
            continue
        if _NEXT_BUTTON_ALLOW_RE.match(txt):
            next_btn = btn
            break
        if _NEXT_BUTTON_CONTAINS_RE.search(txt) and next_btn is None:
            next_btn = btn

    return next_btn, submit_btn


def _compress_screenshot(raw_bytes: bytes) -> Optional[str]:
    if not raw_bytes:
        return None
    data = raw_bytes
    if len(data) > MAX_SCREENSHOT_BYTES:
        try:
            from PIL import Image

            img = Image.open(io.BytesIO(raw_bytes)).convert("RGB")
            for quality in (60, 45, 32):
                buf = io.BytesIO()
                img.save(buf, format="JPEG", quality=quality, optimize=True)
                data = buf.getvalue()
                if len(data) <= MAX_SCREENSHOT_BYTES:
                    break
            if len(data) > MAX_SCREENSHOT_BYTES:
                img.thumbnail((960, 640))
                buf = io.BytesIO()
                img.save(buf, format="JPEG", quality=40, optimize=True)
                data = buf.getvalue()
        except Exception:
            data = raw_bytes[:MAX_SCREENSHOT_BYTES]

    encoded = base64.b64encode(data).decode("ascii")
    if len(encoded) > MAX_BASE64_CHARS:
        return None
    return encoded


class FormWalkerAgent:
    """Playwright-based multi-step application investigator with strict safety guardrails."""

    def __init__(
        self,
        *,
        max_steps: int = MAX_STEPS,
        max_total_seconds: float = MAX_INVESTIGATION_SECONDS,
        nav_timeout_ms: int = NAV_TIMEOUT_MS,
        action_timeout_ms: int = ACTION_TIMEOUT_MS,
        allowed_test_origins: Optional[set[str]] = None,
    ):
        self.max_steps = max(1, min(max_steps, MAX_STEPS))
        self.max_total_seconds = max_total_seconds
        self.nav_timeout_ms = nav_timeout_ms
        self.action_timeout_ms = action_timeout_ms
        self.allowed_test_origins = allowed_test_origins

    async def _safe_autofill(self, page: Any, fields: list[dict[str, Any]]) -> list[str]:
        filled: list[str] = []
        for f in fields:
            idx = f.get("idx")
            if not idx:
                continue
            tag = (f.get("tag") or "").lower()
            ftype = (f.get("type") or "").lower()

            if ftype in ("file", "password", "hidden"):
                continue

            persona_key = _classify_field_persona_key(f)
            if persona_key:
                if persona_key == "first_name":
                    val = "Test"
                elif persona_key == "last_name":
                    val = "Applicant"
                else:
                    val = TEST_PERSONA[persona_key]
                try:
                    loc = page.locator(f'[data-jobshield-idx="{idx}"]').first
                    if tag in ("input", "textarea"):
                        await loc.fill(val, timeout=2000)
                        filled.append(f.get("label") or persona_key)
                    elif tag == "select":
                        opts = f.get("options") or []
                        for opt in opts:
                            if opt and not re.search(r"^(?:select|choose|--)", opt, re.IGNORECASE):
                                await loc.select_option(label=opt, timeout=2000)
                                filled.append(f.get("label") or persona_key)
                                break
                except Exception:
                    continue
                continue

            # Safe non-sensitive dropdowns / radios only when clearly a benign preference
            if _is_safe_preference_choice_field(f):
                try:
                    if tag == "select":
                        loc = page.locator(f'[data-jobshield-idx="{idx}"]').first
                        opts = f.get("options") or []
                        for opt in opts:
                            if opt and not re.search(r"^(?:select|choose|--)", opt, re.IGNORECASE):
                                await loc.select_option(label=opt, timeout=2000)
                                filled.append(f.get("label") or "preference")
                                break
                    elif ftype == "radio":
                        opt_idxs = f.get("optionIdxs") or []
                        for o in opt_idxs:
                            lbl = (o.get("label") or "").lower()
                            if lbl and not _LEGAL_OR_SENSITIVE_FIELD_RE.search(lbl):
                                r_loc = page.locator(f'[data-jobshield-idx="{o["idx"]}"]').first
                                await r_loc.click(timeout=2000)
                                filled.append(f.get("label") or "preference")
                                break
                except Exception:
                    continue
        return filled

    async def _emit(
        self,
        on_progress: Optional[Callable[[str, int], Any]],
        stage: str,
        step: int,
    ) -> None:
        if on_progress is None:
            return
        try:
            res = on_progress(stage, step)
            if asyncio.iscoroutine(res):
                await res
        except Exception:
            pass

    async def investigate(
        self,
        url: str,
        *,
        on_progress: Optional[Callable[[str, int], Any]] = None,
    ) -> tuple[FormWalkResult, str]:
        """Investigate an application URL across up to MAX_STEPS pages.

        Returns (FormWalkResult, aggregated_text_across_steps).
        """
        # 1. ATS Read-Only Protection (checked before browser automation)
        is_ats, ats_dom = is_ats_url(url)
        if is_ats:
            return (
                FormWalkResult(
                    enabled=False,
                    completed=True,
                    status="ats_read_only",
                    status_reason=(
                        f"Established ATS domain ({ats_dom}) detected. Read-only inspection active; "
                        "interactive form filling and progression controls are disabled."
                    ),
                    ats_protected=True,
                    ats_domain=ats_dom,
                    steps_visited=0,
                    form_walk_trace=[],
                ),
                "",
            )

        # 2. Initial SSRF protection
        ssrf = await validate_url_ssrf_async(url, allowed_test_origins=self.allowed_test_origins)
        if not ssrf.allowed:
            status_val = "blocked" if ssrf.error_kind in ("ssrf", "scheme", "invalid") else "incomplete"
            return (
                FormWalkResult(
                    enabled=True,
                    completed=False,
                    status=status_val,  # type: ignore[arg-type]
                    status_reason=ssrf.reason,
                    warnings=[ssrf.reason],
                ),
                "",
            )

        try:
            return await asyncio.wait_for(
                self._run_browser_investigation(url, on_progress=on_progress),
                timeout=self.max_total_seconds,
            )
        except asyncio.TimeoutError:
            return (
                FormWalkResult(
                    enabled=True,
                    completed=False,
                    status="incomplete",
                    status_reason=f"Form investigation timed out after {int(self.max_total_seconds)}s.",
                    warnings=["Investigation time budget exceeded before completion."],
                ),
                "",
            )
        except Exception as exc:
            logger.warning("FormWalker unexpected failure for %s: %s", url, exc)
            return (
                FormWalkResult(
                    enabled=True,
                    completed=False,
                    status="error",
                    status_reason=f"Browser investigation failed safely: {exc}",
                    warnings=[str(exc)],
                ),
                "",
            )

    async def _run_browser_investigation(
        self,
        url: str,
        *,
        on_progress: Optional[Callable[[str, int], Any]] = None,
    ) -> tuple[FormWalkResult, str]:
        from playwright.async_api import async_playwright

        initial_root = _root_domain(url)
        ssrf_violation: Optional[str] = None
        ats_redirect: Optional[str] = None
        external_redirects: list[str] = []
        gateway_redirect_url: Optional[str] = None
        last_main_status: Optional[int] = None

        steps_trace: list[FormWalkStep] = []
        all_payment_findings: list[PaymentIndicatorFinding] = []
        all_sensitive_findings: list[SensitiveDataFinding] = []
        seen_payment_types: set[str] = set()
        seen_sensitive_cats: set[str] = set()
        step_texts: list[str] = []

        screenshot_b64: Optional[str] = None
        screenshot_step: Optional[int] = None
        hidden_fee_found = False
        payment_required = False
        fake_certificate_offer = False
        sensitive_data_requested = False
        best_fee_text: Optional[str] = None
        best_fee_amount: Optional[float] = None
        reached_final_submit = False
        warnings: list[str] = []

        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--no-first-run",
                ],
            )
            context = await browser.new_context(
                viewport={"width": 1280, "height": 800},
                accept_downloads=False,
                ignore_https_errors=False,
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
                ),
            )
            page = await context.new_page()

            async def _route_handler(route: Any) -> None:
                nonlocal ssrf_violation, ats_redirect, gateway_redirect_url, last_main_status

                req = route.request
                req_url = req.url
                res_type = req.resource_type

                if req_url == "about:blank":
                    await route.continue_()
                    return

                # Restrict navigation and subresource requests to HTTP/HTTPS
                parsed_req = urlparse(req_url)
                if parsed_req.scheme.lower() not in ("http", "https"):
                    if req.is_navigation_request():
                        ssrf_violation = f"Blocked non-HTTP(S) navigation scheme: {parsed_req.scheme}"
                    await route.abort("blockedbyclient")
                    return

                # Block heavy/unnecessary external media, images, fonts, and ad trackers
                host_l = _extract_host(req_url)
                if res_type in ("image", "media", "font"):
                    await route.abort("blockedbyclient")
                    return
                if any(host_l == ad or host_l.endswith("." + ad) for ad in _AD_TRACKER_DOMAINS):
                    await route.abort("blockedbyclient")
                    return

                # Revalidate SSRF on every request
                check = await validate_url_ssrf_async(
                    req_url, allowed_test_origins=self.allowed_test_origins
                )
                if not check.allowed:
                    if req.is_navigation_request() or req.frame == page.main_frame:
                        ssrf_violation = check.reason
                    await route.abort("blockedbyclient")
                    return

                # Validate every HTTP redirect hop explicitly before Chromium connects
                if req.is_navigation_request() or res_type in ("document", "script", "xhr", "fetch"):
                    try:
                        cur_url = req_url
                        resp = await route.fetch(max_redirects=0)
                        for _ in range(MAX_REDIRECTS):
                            if 300 <= resp.status < 400 and resp.headers.get("location"):
                                nxt_url = urljoin(cur_url, resp.headers["location"])
                                nxt_check = await validate_url_ssrf_async(
                                    nxt_url, allowed_test_origins=self.allowed_test_origins
                                )
                                if not nxt_check.allowed:
                                    ssrf_violation = f"Blocked redirect to unsafe target: {nxt_check.reason}"
                                    await route.abort("blockedbyclient")
                                    return

                                if req.is_navigation_request():
                                    nxt_ats, nxt_ats_dom = is_ats_url(nxt_url)
                                    if nxt_ats:
                                        ats_redirect = nxt_ats_dom
                                        await route.abort("blockedbyclient")
                                        return
                                    if _root_domain(nxt_url) != initial_root and nxt_url not in external_redirects:
                                        external_redirects.append(nxt_url)
                                    nxt_host = _extract_host(nxt_url)
                                    if any(
                                        nxt_host == pg or nxt_host.endswith("." + pg)
                                        for pg in _PAYMENT_GATEWAY_DOMAINS
                                    ):
                                        gateway_redirect_url = nxt_url
                                        await route.abort("blockedbyclient")
                                        return

                                cur_url = nxt_url
                                resp = await page.request.fetch(cur_url, max_redirects=0)
                            else:
                                break

                        if req.is_navigation_request() and req.frame == page.main_frame:
                            last_main_status = resp.status
                            if _root_domain(cur_url) != initial_root and cur_url not in external_redirects:
                                external_redirects.append(cur_url)

                        if cur_url != req_url and req.is_navigation_request():
                            redir_status = 303 if req.method.upper() != "GET" else 302
                            await route.fulfill(status=redir_status, headers={"Location": cur_url})
                        else:
                            await route.fulfill(response=resp)
                        return
                    except Exception:
                        if ssrf_violation or ats_redirect or gateway_redirect_url:
                            await route.abort("blockedbyclient")
                            return
                        await route.abort("failed")
                        return

                await route.continue_()

            await page.route("**/*", _route_handler)

            try:
                await self._emit(on_progress, "Connecting to application website", 0)
                try:
                    nav_resp = await page.goto(
                        url, wait_until="domcontentloaded", timeout=self.nav_timeout_ms
                    )
                    if nav_resp is not None and last_main_status is None:
                        last_main_status = nav_resp.status
                except Exception as nav_exc:
                    if ssrf_violation:
                        return (
                            FormWalkResult(
                                enabled=True,
                                completed=False,
                                status="blocked",
                                status_reason=ssrf_violation,
                                external_redirects=external_redirects,
                                warnings=[ssrf_violation],
                            ),
                            "",
                        )
                    if ats_redirect:
                        return (
                            FormWalkResult(
                                enabled=False,
                                completed=True,
                                status="ats_read_only",
                                status_reason=(
                                    f"URL redirected to established ATS ({ats_redirect}). "
                                    "Switched to read-only protection; interactive form filling disabled."
                                ),
                                ats_protected=True,
                                ats_domain=ats_redirect,
                                external_redirects=external_redirects,
                            ),
                            "",
                        )
                    if gateway_redirect_url:
                        return (
                            FormWalkResult(
                                enabled=True,
                                completed=True,
                                status="completed",
                                status_reason=f"Redirected to external payment gateway ({gateway_redirect_url}).",
                                steps_visited=1,
                                hidden_fee_found=True,
                                payment_required=True,
                                external_redirects=external_redirects,
                                form_walk_trace=[
                                    FormWalkStep(
                                        step_number=1,
                                        page_url=url,
                                        page_summary="External payment gateway redirect",
                                        payment_indicators=["External payment gateway redirect"],
                                        trap_detected=True,
                                        status_state="red",
                                        risk_severity="critical",
                                        risk_type="PAYMENT_GATEWAY",
                                        risk_details=f"Application redirected directly to payment gateway: {gateway_redirect_url}",
                                        evidence_text=gateway_redirect_url,
                                        action_taken="Stopped immediately before loading external payment gateway.",
                                    )
                                ],
                            ),
                            f"Application redirected to external payment gateway: {gateway_redirect_url}",
                        )
                    return (
                        FormWalkResult(
                            enabled=True,
                            completed=False,
                            status="incomplete",
                            status_reason=f"Failed to load application URL: {nav_exc}",
                            warnings=[str(nav_exc)],
                        ),
                        "",
                    )

                # Re-verify final landed URL for ATS or SSRF
                landed_url = page.url or url
                landed_ats, landed_ats_dom = is_ats_url(landed_url)
                if landed_ats:
                    return (
                        FormWalkResult(
                            enabled=False,
                            completed=True,
                            status="ats_read_only",
                            status_reason=(
                                f"Landed on established ATS domain ({landed_ats_dom}). "
                                "Read-only protection active; interactive walking disabled."
                            ),
                            ats_protected=True,
                            ats_domain=landed_ats_dom,
                            external_redirects=external_redirects,
                        ),
                        "",
                    )

                if _root_domain(landed_url) != initial_root and landed_url not in external_redirects:
                    external_redirects.append(landed_url)

                # Short settle wait for JS frameworks
                await page.wait_for_timeout(600)

                final_status = "completed"
                final_reason: Optional[str] = None

                for step_num in range(1, self.max_steps + 1):
                    await self._emit(on_progress, f"Inspecting Page {step_num}", step_num)
                    snapshot = await page.evaluate(_DOM_EXTRACT_JS)

                    blocker = _detect_blocker(snapshot, last_main_status)
                    if blocker:
                        b_status, b_reason = blocker
                        final_status = b_status
                        final_reason = b_reason
                        warnings.append(b_reason)
                        if not steps_trace:
                            steps_trace.append(
                                FormWalkStep(
                                    step_number=step_num,
                                    page_url=snapshot.get("page_url"),
                                    page_title=snapshot.get("page_title") or None,
                                    page_summary="Access restricted / verification gate",
                                    trap_detected=False,
                                    status_state="gray",
                                    risk_severity="none",
                                    risk_details=b_reason,
                                    action_taken="Inspection paused due to security/access gate.",
                                    inspected=False,
                                )
                            )
                        else:
                            steps_trace.append(
                                FormWalkStep(
                                    step_number=step_num,
                                    page_url=snapshot.get("page_url"),
                                    page_title=snapshot.get("page_title") or None,
                                    page_summary="Step gated by verification or login wall",
                                    trap_detected=False,
                                    status_state="gray",
                                    risk_severity="none",
                                    risk_details=b_reason,
                                    action_taken="Stopped safely at access gate.",
                                    inspected=False,
                                )
                            )
                        break

                    vis_text = (snapshot.get("visible_text") or "").strip()
                    if vis_text:
                        step_texts.append(f"[Step {step_num} — {snapshot.get('page_url', url)}]\n{vis_text[:4000]}")

                    await self._emit(on_progress, "Checking form fields", step_num)
                    if step_num > 1:
                        await self._emit(on_progress, "Inspecting hidden application requirements", step_num)
                    step_analysis = _analyze_step_snapshot(snapshot, step_num)

                    # Aggregate unique payment indicators
                    for pf in step_analysis.payment_findings:
                        hidden_fee_found = True
                        payment_required = True
                        if pf.indicator_type not in seen_payment_types:
                            seen_payment_types.add(pf.indicator_type)
                            all_payment_findings.append(pf)
                        if pf.amount_value is not None and (best_fee_amount is None or pf.amount_value > best_fee_amount):
                            best_fee_amount = pf.amount_value
                            best_fee_text = pf.amount_text
                        elif pf.amount_text and not best_fee_text:
                            best_fee_text = pf.amount_text

                    if step_analysis.fake_certificate_offer:
                        fake_certificate_offer = True

                    # Aggregate unique sensitive data indicators
                    for sf in step_analysis.sensitive_findings:
                        sensitive_data_requested = True
                        if sf.category not in seen_sensitive_cats:
                            seen_sensitive_cats.add(sf.category)
                            all_sensitive_findings.append(sf)

                    fields_raw = snapshot.get("fields") or []
                    field_details = [
                        FormFieldInfo(
                            label=str(f.get("label") or f.get("name") or f.get("type") or "Unnamed Field"),
                            field_type=str(f.get("type") or "text"),
                            required=bool(f.get("required")),
                            placeholder=(f.get("placeholder") or None),
                            options=[str(o) for o in (f.get("options") or [])[:15]],
                        )
                        for f in fields_raw
                    ]
                    field_labels = list(dict.fromkeys(fd.label for fd in field_details if fd.label))
                    if step_analysis.payment_findings and not field_labels:
                        field_labels = [pf.label for pf in step_analysis.payment_findings]

                    pay_labels = [
                        f"{pf.label} ({pf.amount_text})" if pf.amount_text else pf.label
                        for pf in step_analysis.payment_findings
                    ]
                    sens_labels = [
                        f"{sf.label} [{sf.severity}]"
                        for sf in step_analysis.sensitive_findings
                    ]

                    # Determine step state & severity
                    has_critical_sens = any(s.severity == "critical" for s in step_analysis.sensitive_findings)
                    has_high_sens = any(s.severity == "high" for s in step_analysis.sensitive_findings)

                    if step_analysis.immediate_stop:
                        status_state = "red"
                        risk_sev = "critical" if (step_analysis.payment_findings or has_critical_sens) else "high"
                    elif step_analysis.sensitive_findings:
                        status_state = "yellow"
                        risk_sev = "high" if has_high_sens else "medium"
                    else:
                        status_state = "green"
                        risk_sev = "none"

                    # Step 2: Immediate Stop Condition -> capture screenshot of this suspicious step & halt
                    if step_analysis.immediate_stop:
                        if screenshot_b64 is None:
                            try:
                                raw_shot = await page.screenshot(
                                    type="jpeg", quality=74, full_page=False, timeout=5000
                                )
                                screenshot_b64 = _compress_screenshot(raw_shot)
                                screenshot_step = step_num
                            except Exception:
                                pass

                        action_taken = "Investigation stopped immediately before payment or credential submission."
                        steps_trace.append(
                            FormWalkStep(
                                step_number=step_num,
                                page_url=snapshot.get("page_url"),
                                page_title=snapshot.get("page_title") or None,
                                page_summary=_summarize_step(snapshot, step_analysis, step_num),
                                fields_detected=field_labels,
                                field_details=field_details,
                                payment_indicators=pay_labels,
                                sensitive_requests=sens_labels,
                                trap_detected=True,
                                status_state=status_state,  # type: ignore[arg-type]
                                risk_severity=risk_sev,  # type: ignore[arg-type]
                                risk_type=step_analysis.risk_type,
                                risk_details=step_analysis.risk_details,
                                evidence_text=step_analysis.evidence_text,
                                amount_text=step_analysis.amount_text,
                                action_taken=action_taken,
                                inspected=True,
                            )
                        )
                        final_status = "completed"
                        final_reason = step_analysis.stop_reason
                        break

                    # No immediate stop condition: check controls for progression
                    next_btn, submit_btn = _select_navigation_controls(snapshot.get("buttons") or [])

                    # Capture non-trap high-risk PII details on the step if present
                    step_risk_type = None
                    step_risk_details = None
                    step_evidence = None
                    if step_analysis.sensitive_findings:
                        top_s = step_analysis.sensitive_findings[0]
                        step_risk_type = f"{top_s.category}_REQUEST"
                        step_risk_details = "; ".join(f"{s.label}: {s.reason}" for s in step_analysis.sensitive_findings[:2])
                        step_evidence = top_s.evidence

                    if next_btn is None:
                        if submit_btn is not None:
                            reached_final_submit = True
                            action_taken = (
                                f"Reached final submission control ('{submit_btn['text']}'); "
                                "stopped safely without submitting application."
                            )
                        else:
                            action_taken = "Inspected page; no further multi-step progression control found."

                        steps_trace.append(
                            FormWalkStep(
                                step_number=step_num,
                                page_url=snapshot.get("page_url"),
                                page_title=snapshot.get("page_title") or None,
                                page_summary=_summarize_step(snapshot, step_analysis, step_num),
                                fields_detected=field_labels,
                                field_details=field_details,
                                payment_indicators=pay_labels,
                                sensitive_requests=sens_labels,
                                trap_detected=False,
                                status_state=status_state,  # type: ignore[arg-type]
                                risk_severity=risk_sev,  # type: ignore[arg-type]
                                risk_type=step_risk_type,
                                risk_details=step_risk_details,
                                evidence_text=step_evidence,
                                action_taken=action_taken,
                                inspected=True,
                            )
                        )
                        final_status = "completed"
                        final_reason = action_taken
                        break

                    if step_num >= self.max_steps:
                        action_taken = f"Reached bounded inspection limit ({self.max_steps} steps); stopped safely."
                        steps_trace.append(
                            FormWalkStep(
                                step_number=step_num,
                                page_url=snapshot.get("page_url"),
                                page_title=snapshot.get("page_title") or None,
                                page_summary=_summarize_step(snapshot, step_analysis, step_num),
                                fields_detected=field_labels,
                                field_details=field_details,
                                payment_indicators=pay_labels,
                                sensitive_requests=sens_labels,
                                trap_detected=False,
                                status_state=status_state,  # type: ignore[arg-type]
                                risk_severity=risk_sev,  # type: ignore[arg-type]
                                risk_type=step_risk_type,
                                risk_details=step_risk_details,
                                evidence_text=step_evidence,
                                action_taken=action_taken,
                                inspected=True,
                            )
                        )
                        final_status = "completed"
                        final_reason = action_taken
                        break

                    # Step 3: Safe Synthetic Auto-Fill for non-sensitive required fields
                    filled_labels = await self._safe_autofill(page, fields_raw)

                    pre_sig = hashlib.sha256(
                        f"{page.url}|{vis_text}|{'|'.join(field_labels)}".encode("utf-8", errors="ignore")
                    ).hexdigest()

                    # Step 4: Click safe Next / Continue progression button
                    btn_label = next_btn.get("text") or "Next"
                    await self._emit(on_progress, "Navigating to next step", step_num)
                    try:
                        await page.locator(f'[data-jobshield-idx="{next_btn["idx"]}"]').first.click(
                            timeout=self.action_timeout_ms
                        )
                    except Exception as click_exc:
                        steps_trace.append(
                            FormWalkStep(
                                step_number=step_num,
                                page_url=snapshot.get("page_url"),
                                page_title=snapshot.get("page_title") or None,
                                page_summary=_summarize_step(snapshot, step_analysis, step_num),
                                fields_detected=field_labels,
                                field_details=field_details,
                                payment_indicators=pay_labels,
                                sensitive_requests=sens_labels,
                                trap_detected=False,
                                status_state=status_state,  # type: ignore[arg-type]
                                risk_severity=risk_sev,  # type: ignore[arg-type]
                                risk_type=step_risk_type,
                                risk_details=step_risk_details,
                                evidence_text=step_evidence,
                                action_taken=f"Could not advance past '{btn_label}': {click_exc}",
                                inspected=True,
                            )
                        )
                        final_status = "incomplete"
                        final_reason = f"Navigation to step {step_num + 1} failed safely."
                        break

                    # Wait briefly for page transition (URL change or DOM update)
                    transitioned = False
                    deadline = time.monotonic() + 3.5
                    while time.monotonic() < deadline:
                        await page.wait_for_timeout(250)
                        if ssrf_violation or gateway_redirect_url or ats_redirect:
                            transitioned = True
                            break
                        try:
                            cur_snap = await page.evaluate(
                                "() => ({url: window.location.href, text: (document.body?.innerText || '').trim(), inputs: Array.from(document.querySelectorAll('input,textarea,select')).filter(e => e.offsetParent !== null).map(e => e.name || e.id || e.placeholder || e.type).join('|')})"
                            )
                            cur_sig = hashlib.sha256(
                                f"{cur_snap.get('url')}|{cur_snap.get('text')}|{cur_snap.get('inputs')}".encode(
                                    "utf-8", errors="ignore"
                                )
                            ).hexdigest()
                            if cur_sig != pre_sig:
                                transitioned = True
                                break
                        except Exception:
                            # Context destroyed during navigation -> wait for new document load
                            try:
                                await page.wait_for_load_state("domcontentloaded", timeout=4000)
                                transitioned = True
                                break
                            except Exception:
                                break

                    if ssrf_violation:
                        steps_trace.append(
                            FormWalkStep(
                                step_number=step_num,
                                page_url=snapshot.get("page_url"),
                                page_title=snapshot.get("page_title") or None,
                                page_summary=_summarize_step(snapshot, step_analysis, step_num),
                                fields_detected=field_labels,
                                field_details=field_details,
                                payment_indicators=pay_labels,
                                sensitive_requests=sens_labels,
                                trap_detected=False,
                                status_state=status_state,  # type: ignore[arg-type]
                                risk_severity=risk_sev,  # type: ignore[arg-type]
                                risk_type=step_risk_type,
                                risk_details=step_risk_details,
                                evidence_text=step_evidence,
                                action_taken=f"Clicked '{btn_label}' -> blocked unsafe redirect.",
                                inspected=True,
                            )
                        )
                        final_status = "blocked"
                        final_reason = ssrf_violation
                        warnings.append(ssrf_violation)
                        break

                    if ats_redirect:
                        steps_trace.append(
                            FormWalkStep(
                                step_number=step_num,
                                page_url=snapshot.get("page_url"),
                                page_title=snapshot.get("page_title") or None,
                                page_summary=_summarize_step(snapshot, step_analysis, step_num),
                                fields_detected=field_labels,
                                field_details=field_details,
                                payment_indicators=pay_labels,
                                sensitive_requests=sens_labels,
                                trap_detected=False,
                                status_state=status_state,  # type: ignore[arg-type]
                                risk_severity=risk_sev,  # type: ignore[arg-type]
                                risk_type=step_risk_type,
                                risk_details=step_risk_details,
                                evidence_text=step_evidence,
                                action_taken=f"Clicked '{btn_label}' -> redirected to ATS ({ats_redirect}); stopped safely.",
                                inspected=True,
                            )
                        )
                        return (
                            FormWalkResult(
                                enabled=False,
                                completed=True,
                                status="ats_read_only",
                                status_reason=(
                                    f"Application redirected to established ATS ({ats_redirect}). "
                                    "Switched to read-only mode; interactive form filling disabled."
                                ),
                                ats_protected=True,
                                ats_domain=ats_redirect,
                                steps_visited=sum(1 for s in steps_trace if s.inspected),
                                external_redirects=external_redirects,
                                form_walk_trace=steps_trace,
                            ),
                            "\n\n".join(step_texts),
                        )

                    if gateway_redirect_url:
                        hidden_fee_found = True
                        payment_required = True
                        steps_trace.append(
                            FormWalkStep(
                                step_number=step_num,
                                page_url=snapshot.get("page_url"),
                                page_title=snapshot.get("page_title") or None,
                                page_summary=_summarize_step(snapshot, step_analysis, step_num),
                                fields_detected=field_labels,
                                field_details=field_details,
                                payment_indicators=pay_labels,
                                sensitive_requests=sens_labels,
                                trap_detected=False,
                                status_state=status_state,  # type: ignore[arg-type]
                                risk_severity=risk_sev,  # type: ignore[arg-type]
                                action_taken=f"Clicked '{btn_label}' -> triggered payment gateway redirect.",
                                inspected=True,
                            )
                        )
                        steps_trace.append(
                            FormWalkStep(
                                step_number=step_num + 1,
                                page_url=gateway_redirect_url,
                                page_summary="External payment gateway redirect",
                                fields_detected=["Payment Gateway"],
                                payment_indicators=["External payment gateway"],
                                trap_detected=True,
                                status_state="red",
                                risk_severity="critical",
                                risk_type="PAYMENT_GATEWAY",
                                risk_details=f"Clicking '{btn_label}' redirected to payment gateway: {gateway_redirect_url}",
                                evidence_text=gateway_redirect_url,
                                action_taken="Stopped immediately before opening payment gateway.",
                                inspected=True,
                            )
                        )
                        final_status = "completed"
                        final_reason = f"Stopped at payment gateway redirect ({gateway_redirect_url})."
                        break

                    if not transitioned:
                        pause_note = (
                            f"Clicked '{btn_label}', but form did not advance "
                            "(likely requires unfillable document upload, legal consent, or identity/eligibility input)."
                        )
                        steps_trace.append(
                            FormWalkStep(
                                step_number=step_num,
                                page_url=snapshot.get("page_url"),
                                page_title=snapshot.get("page_title") or None,
                                page_summary=_summarize_step(snapshot, step_analysis, step_num),
                                fields_detected=field_labels,
                                field_details=field_details,
                                payment_indicators=pay_labels,
                                sensitive_requests=sens_labels,
                                trap_detected=False,
                                status_state=status_state,  # type: ignore[arg-type]
                                risk_severity=risk_sev,  # type: ignore[arg-type]
                                risk_type=step_risk_type,
                                risk_details=step_risk_details,
                                evidence_text=step_evidence,
                                action_taken=pause_note,
                                inspected=True,
                            )
                        )
                        final_status = "incomplete"
                        final_reason = pause_note
                        break

                    # Successfully advanced to next step
                    steps_trace.append(
                        FormWalkStep(
                            step_number=step_num,
                            page_url=snapshot.get("page_url"),
                            page_title=snapshot.get("page_title") or None,
                            page_summary=_summarize_step(snapshot, step_analysis, step_num),
                            fields_detected=field_labels,
                            field_details=field_details,
                            payment_indicators=pay_labels,
                            sensitive_requests=sens_labels,
                            trap_detected=False,
                            status_state=status_state,  # type: ignore[arg-type]
                            risk_severity=risk_sev,  # type: ignore[arg-type]
                            risk_type=step_risk_type,
                            risk_details=step_risk_details,
                            evidence_text=step_evidence,
                            action_taken=(
                                f"Auto-filled {', '.join(filled_labels)} with sandbox persona and clicked '{btn_label}'."
                                if filled_labels
                                else f"Clicked '{btn_label}' to inspect next step."
                            ),
                            inspected=True,
                        )
                    )
                    # Check if transitioned URL moved to external domain
                    cur_url_after = page.url or ""
                    if cur_url_after and _root_domain(cur_url_after) != initial_root:
                        if cur_url_after not in external_redirects:
                            external_redirects.append(cur_url_after)

                inspected_count = sum(1 for s in steps_trace if s.inspected)
                if final_status in ("blocked", "unsupported"):
                    completed_flag = False
                elif final_status == "incomplete" and not hidden_fee_found:
                    completed_flag = False
                else:
                    completed_flag = True

                result = FormWalkResult(
                    enabled=True,
                    completed=completed_flag,
                    status=final_status,  # type: ignore[arg-type]
                    status_reason=final_reason,
                    ats_protected=False,
                    ats_domain=None,
                    steps_visited=inspected_count,
                    hidden_fee_found=hidden_fee_found,
                    payment_required=payment_required,
                    registration_fee=best_fee_text,
                    registration_fee_amount=best_fee_amount,
                    fake_certificate_offer=fake_certificate_offer,
                    sensitive_data_requested=sensitive_data_requested,
                    sensitive_data_findings=all_sensitive_findings,
                    payment_indicators=all_payment_findings,
                    screenshot_base64=screenshot_b64,
                    screenshot_mime_type="image/jpeg" if screenshot_b64 else None,
                    screenshot_step=screenshot_step,
                    reached_final_submit=reached_final_submit,
                    external_redirects=external_redirects,
                    warnings=warnings,
                    form_walk_trace=steps_trace,
                )
                return result, "\n\n".join(step_texts)

            finally:
                try:
                    await context.close()
                except Exception:
                    pass
                try:
                    await browser.close()
                except Exception:
                    pass
