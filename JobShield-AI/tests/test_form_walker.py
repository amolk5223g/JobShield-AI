"""Comprehensive Playwright & API tests for FormWalkerAgent across all 12 scenarios."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest
from fastapi.testclient import TestClient

from agents.analyst_agent import AnalystAgent
from agents.form_walker_agent import FormWalkerAgent, MAX_STEPS, TEST_PERSONA, is_ats_url, validate_url_ssrf
from agents.link_reader_agent import LinkReaderAgent
from api.main import app, orchestrator
from ml.predict import predict_job


# ---------------------------------------------------------------------------
# Local Mock Multi-Scenario HTTP Server
# ---------------------------------------------------------------------------


def _build_mock_server():
    state: dict[str, Any] = {
        "submitted_paths": [],
        "internal_secret_hits": 0,
        "secondary_port": 0,
    }

    class MockHandler(BaseHTTPRequestHandler):
        def _send_html(self, html: str, status: int = 200) -> None:
            body = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            state["submitted_paths"].append(self.path)
            self._send_html("<h1>Submitted!</h1>")

        def do_GET(self):
            path = self.path.split("?")[0]

            # 1. Normal single-page job application form
            if path == "/single-legit":
                self._send_html(
                    """<!doctype html><html><head><title>Backend Intern Application</title></head><body>
                    <h1>Software Engineering Intern — Northstar Cloud Systems</h1>
                    <p>Onsite Bengaluru. Stipend: INR 35,000/month. No registration fee or deposit is charged.</p>
                    <form action="/submit-app" method="post">
                      <label for="n">Full Name *</label><input id="n" name="full_name" required>
                      <label for="e">Email *</label><input id="e" name="email" type="email" required>
                      <label for="c">City</label><input id="c" name="city">
                      <button type="submit">Submit Application</button>
                    </form></body></html>"""
                )
                return

            # 2. Google Form style multi-page (Page 1 -> Page 2)
            if path == "/google-form":
                self._send_html(
                    """<!doctype html><html><head><title>Campus Internship Form - Google Forms</title></head><body>
                    <div role="heading">Campus Internship Application</div>
                    <div id="gf-step1">
                      <div role="listitem">
                        <div role="heading" class="M7eMe">Full Name *</div>
                        <input type="text" aria-label="Full Name" required>
                      </div>
                      <div role="listitem">
                        <div role="heading" class="M7eMe">Email Address *</div>
                        <input type="email" aria-label="Email Address" required>
                      </div>
                      <div role="listitem">
                        <div role="heading" class="M7eMe">Preferred Track</div>
                        <div role="radiogroup" aria-label="Preferred Track">
                          <div role="radio" data-value="Backend Engineering" tabindex="0">Backend Engineering</div>
                          <div role="radio" data-value="Data Science" tabindex="0">Data Science</div>
                        </div>
                      </div>
                      <div role="button" jsname="OCpkoe" onclick="document.getElementById('gf-step1').style.display='none';document.getElementById('gf-step2').style.display='block';">Next</div>
                    </div>
                    <div id="gf-step2" style="display:none">
                      <div role="listitem">
                        <div role="heading" class="M7eMe">Mandatory Registration Fee Payment</div>
                        <p>Pay ₹750 registration fee via UPI ID verify.intern@okaxis to unlock assessment.</p>
                        <input type="text" aria-label="UPI Transaction ID" required>
                      </div>
                      <div role="button">Submit</div>
                    </div>
                    </body></html>"""
                )
                return

            # 3. Typeform style SPA multi-step application
            if path == "/typeform":
                self._send_html(
                    """<!doctype html><html><head><title>Typeform — Internship Intake</title></head><body>
                    <div id="tf-app"></div>
                    <script>
                      const steps = [
                        `<div data-qa="question-1">
                           <h2 data-qa="block-title">What is your full name?</h2>
                           <input type="text" name="name" placeholder="Type your answer here..." />
                           <button type="button" data-qa="ok-button-visible" onclick="render(1)">OK</button>
                         </div>`,
                        `<div data-qa="question-2">
                           <h2 data-qa="block-title">Which college do you attend?</h2>
                           <input type="text" name="college" placeholder="Your college" />
                           <button type="button" data-qa="ok-button-visible" onclick="render(2)">Continue</button>
                         </div>`,
                        `<div data-qa="question-3">
                           <h2 data-qa="block-title">Final Verification Step</h2>
                           <p>Pay ₹599 onboarding fee via QR code scan & pay below.</p>
                           <img alt="UPI QR Code" src="/qr.png" />
                           <button type="button" onclick="alert('paid')">Submit</button>
                         </div>`
                      ];
                      function render(i) { document.getElementById('tf-app').innerHTML = steps[i]; }
                      render(0);
                    </script>
                    </body></html>"""
                )
                return

            # 4. Custom 3-page form hiding registration fee on Page 3
            if path == "/custom-hidden-fee":
                self._send_html(
                    """<!doctype html><html><head><title>Data Analytics Intern — NexaGrow</title></head><body>
                    <h1>NexaGrow Remote Internship</h1>
                    <p>Join our 3-month remote internship program. Stipend INR 20,000/month. Contact hr@nexagrow.example</p>
                    <div id="p1">
                      <h2>Step 1: Basic Details</h2>
                      <label for="f1">Full Name *</label><input id="f1" name="full_name" required>
                      <label for="f2">Email *</label><input id="f2" name="email" type="email" required>
                      <label for="f3">College</label><input id="f3" name="college">
                      <button type="button" onclick="p1.style.display='none';p2.style.display='block';">Next</button>
                    </div>
                    <div id="p2" style="display:none">
                      <h2>Step 2: Contact &amp; Location</h2>
                      <label for="f4">Phone *</label><input id="f4" name="phone" type="tel" required>
                      <label for="f5">City *</label><input id="f5" name="city" required>
                      <button type="button" onclick="p2.style.display='none';p3.style.display='block';">Continue</button>
                    </div>
                    <div id="p3" style="display:none">
                      <h2>Step 3: Slot Confirmation &amp; Registration Fee</h2>
                      <p>Mandatory registration fee of ₹999 must be paid to complete your internship registration.</p>
                      <label for="f6">UTR / Transaction ID</label><input id="f6" name="utr">
                      <button type="button">Pay Now</button>
                    </div>
                    </body></html>"""
                )
                return

            # 5. Internship form requesting certificate fee on Page 3
            if path == "/certificate-fee":
                self._send_html(
                    """<!doctype html><html><head><title>AI Summer Internship</title></head><body>
                    <h1>AI Research Internship</h1>
                    <div id="s1">
                      <h2>Basic Internship Application Details</h2>
                      <label for="cn">Name *</label><input id="cn" name="name" required>
                      <label for="ce">Email *</label><input id="ce" name="email" type="email" required>
                      <label for="cc">College *</label><input id="cc" name="college" required>
                      <button type="button" onclick="s1.style.display='none';s2.style.display='block';">Next</button>
                    </div>
                    <div id="s2" style="display:none">
                      <h2>Internship Registration Information</h2>
                      <label for="cp">Phone *</label><input id="cp" name="phone" required>
                      <label for="cl">City</label><input id="cl" name="city">
                      <button type="button" onclick="s2.style.display='none';s3.style.display='block';">Proceed</button>
                    </div>
                    <div id="s3" style="display:none">
                      <h2>Certificate Payment Requirement</h2>
                      <p>Pay ₹499 to receive your internship completion certificate via UPI.</p>
                      <label for="cu">UPI Payment Confirmation</label><input id="cu" name="upi_ref">
                      <button type="button">Confirm Payment</button>
                    </div>
                    </body></html>"""
                )
                return

            # 6. Application requesting Aadhaar or PAN details (no fee!)
            if path == "/aadhaar-pan":
                self._send_html(
                    """<!doctype html><html><head><title>Operations Intern Portal</title></head><body>
                    <h1>Operations Intern — Acme Corp</h1>
                    <p>Official corporate internship at Acme Corp (careers@acmecorp.example). No registration fee.</p>
                    <form action="/submit-app" method="post">
                      <label for="an">Full Name</label><input id="an" name="name">
                      <label for="ae">Email</label><input id="ae" name="email" type="email">
                      <label for="aa">Aadhaar Number</label><input id="aa" name="aadhaar" placeholder="Enter 12-digit Aadhaar">
                      <label for="ap">PAN Card Number</label><input id="ap" name="pan_number" placeholder="ABCDE1234F">
                      <button type="submit">Submit Application</button>
                    </form></body></html>"""
                )
                return

            # 6b. Single PII field (Aadhaar only on clean corporate form)
            if path == "/aadhaar-single":
                self._send_html(
                    """<!doctype html><html><head><title>Campus Intern</title></head><body>
                    <h1>Software Intern — Verified Corp</h1>
                    <p>Stipend INR 30,000/month. Corporate contact: talent@verifiedcorp.example. Zero application fee.</p>
                    <form action="/submit-app" method="post">
                      <label for="sn">Full Name</label><input id="sn" name="name">
                      <label for="sa">Aadhaar Number</label><input id="sa" name="aadhaar">
                      <button type="submit">Submit Application</button>
                    </form></body></html>"""
                )
                return

            # 7a. Application requesting OTP
            if path == "/otp-trap":
                self._send_html(
                    """<!doctype html><html><head><title>KYC Internship Verification</title></head><body>
                    <h1>FastTrack Internship</h1>
                    <form>
                      <label for="on">Full Name</label><input id="on" name="name">
                      <label for="op">Enter Bank SMS OTP</label><input id="op" name="otp" placeholder="6-digit OTP">
                      <button type="button">Submit</button>
                    </form></body></html>"""
                )
                return

            # 7b. Application requesting bank / card credentials
            if path == "/bank-card-trap":
                self._send_html(
                    """<!doctype html><html><head><title>Payroll Setup Before Interview</title></head><body>
                    <h1>Remote Trainee Application</h1>
                    <form>
                      <label for="bn">Full Name</label><input id="bn" name="name">
                      <label for="ba">Bank Account Number</label><input id="ba" name="bank_account">
                      <label for="bc">Debit Card Number</label><input id="bc" name="card_number">
                      <label for="bv">CVV</label><input id="bv" name="cvv" type="password">
                      <button type="button">Continue</button>
                    </form></body></html>"""
                )
                return

            # 8. Legitimate multi-step application ending at Final Submit button
            if path == "/legit-multistep":
                self._send_html(
                    """<!doctype html><html><head><title>SWE Intern — Northstar</title></head><body>
                    <h1>Software Engineering Intern</h1>
                    <p>Paid 6-month engineering internship. Stipend INR 40,000/month. Zero application fee; we never charge candidates.</p>
                    <div id="ls1">
                      <h2>Step 1: Applicant Profile</h2>
                      <label for="ln">Full Name *</label><input id="ln" name="full_name" required>
                      <label for="le">Email *</label><input id="le" name="email" type="email" required>
                      <button type="button" onclick="ls1.style.display='none';ls2.style.display='block';">Save and Continue</button>
                    </div>
                    <div id="ls2" style="display:none">
                      <h2>Step 2: Academic &amp; Review</h2>
                      <label for="lc">College</label><input id="lc" name="college">
                      <label for="lcity">City</label><input id="lcity" name="city">
                      <form action="/submit-app" method="post">
                        <button type="submit">Submit Application</button>
                      </form>
                    </div>
                    </body></html>"""
                )
                return

            # 6-step form to verify MAX_STEPS = 4 cap
            if path == "/six-steps":
                self._send_html(
                    """<!doctype html><html><head><title>Long Form</title></head><body>
                    <div id="box"></div>
                    <script>
                      let cur = 1;
                      function show(n) {
                        cur = n;
                        document.getElementById('box').innerHTML = `<h2>Step ${n}</h2><input name="name" placeholder="Name"/><button type="button" onclick="show(${n+1})">Next</button>`;
                      }
                      show(1);
                    </script></body></html>"""
                )
                return

            # 10. CAPTCHA protected page
            if path == "/captcha-gate":
                self._send_html(
                    """<!doctype html><html><head><title>Security Check</title></head><body>
                    <h1>Verify you are human</h1>
                    <p>Please complete the security check below before accessing the application.</p>
                    <div class="g-recaptcha" style="width:300px;height:80px;">I'm not a robot</div>
                    </body></html>"""
                )
                return

            # 11. External redirect scenarios
            if path == "/redir-to-safe-secondary":
                sec_port = state["secondary_port"]
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{sec_port}/landing")
                self.end_headers()
                return

            if path == "/redir-to-gateway":
                self.send_response(302)
                self.send_header("Location", "https://rzp.io/l/pay-intern-fee")
                self.end_headers()
                return

            if path == "/redir-to-ssrf-metadata":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return

            if path == "/redir-to-ats":
                self.send_response(302)
                self.send_header("Location", "https://boards.greenhouse.io/example/jobs/999")
                self.end_headers()
                return

            if path == "/landing":
                self._send_html(
                    """<!doctype html><html><head><title>External Partner Portal</title></head><body>
                    <h1>Partner Internship Form</h1>
                    <p>Pay ₹299 processing fee to continue.</p>
                    <input name="email" type="email"><button type="button">Submit</button>
                    </body></html>"""
                )
                return

            if path == "/internal-secret":
                state["internal_secret_hits"] += 1
                self._send_html("SECRET_INTERNAL_DATA")
                return

            self._send_html("Not found", status=404)

        def log_message(self, format, *args):
            pass

    srv1 = HTTPServer(("127.0.0.1", 0), MockHandler)
    srv2 = HTTPServer(("127.0.0.1", 0), MockHandler)
    state["secondary_port"] = srv2.server_address[1]
    t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t1.start()
    t2.start()
    return srv1, srv2, state


@pytest.fixture(scope="module")
def mock_servers():
    srv1, srv2, state = _build_mock_server()
    p1 = srv1.server_address[1]
    p2 = srv2.server_address[1]
    try:
        yield {
            "base1": f"http://127.0.0.1:{p1}",
            "base2": f"http://127.0.0.1:{p2}",
            "origins": {f"127.0.0.1:{p1}", f"127.0.0.1:{p2}"},
            "state": state,
        }
    finally:
        srv1.shutdown()
        srv2.shutdown()


# ---------------------------------------------------------------------------
# Unit & Scenario Tests (1–12)
# ---------------------------------------------------------------------------


def test_scenario_1_single_page_legit_form(mock_servers):
    mock_servers["state"]["submitted_paths"].clear()
    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
    res, agg_text = pytest.importorskip("asyncio").run(
        agent.investigate(f"{mock_servers['base1']}/single-legit")
    )
    assert res.enabled is True
    assert res.completed is True
    assert res.status == "completed"
    assert res.steps_visited == 1
    assert res.hidden_fee_found is False
    assert res.payment_required is False
    assert res.reached_final_submit is True
    assert res.form_walk_trace[0].status_state == "green"
    assert mock_servers["state"]["submitted_paths"] == []
    assert "No registration fee" in agg_text


def test_scenario_2_google_form_multipage(mock_servers):
    import asyncio

    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
    res, _ = asyncio.run(agent.investigate(f"{mock_servers['base1']}/google-form"))
    assert res.completed is True
    assert res.steps_visited == 2
    assert res.hidden_fee_found is True
    assert res.payment_required is True
    assert res.registration_fee == "₹750"
    assert res.form_walk_trace[0].status_state == "green"
    assert res.form_walk_trace[1].status_state == "red"
    assert res.form_walk_trace[1].trap_detected is True
    assert res.screenshot_base64 is not None
    assert res.screenshot_step == 2
    # Validate base64 decodes cleanly
    raw = base64.b64decode(res.screenshot_base64)
    assert len(raw) > 1000


def test_scenario_3_typeform_multistep_spa(mock_servers):
    import asyncio

    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
    res, _ = asyncio.run(agent.investigate(f"{mock_servers['base1']}/typeform"))
    assert res.completed is True
    assert res.steps_visited == 3
    assert res.hidden_fee_found is True
    assert res.payment_required is True
    assert res.registration_fee == "₹599"
    assert res.form_walk_trace[2].trap_detected is True
    assert res.form_walk_trace[2].status_state == "red"
    assert res.screenshot_step == 3


def test_scenario_4_custom_hidden_registration_fee_page3(mock_servers):
    import asyncio

    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
    res, agg_text = asyncio.run(agent.investigate(f"{mock_servers['base1']}/custom-hidden-fee"))
    assert res.steps_visited == 3
    assert res.hidden_fee_found is True
    assert res.payment_required is True
    assert res.registration_fee == "₹999"
    assert res.registration_fee_amount == 999.0
    assert res.screenshot_step == 3
    assert res.form_walk_trace[0].status_state == "green"
    assert res.form_walk_trace[1].status_state == "green"
    assert res.form_walk_trace[2].status_state == "red"

    # End-to-end Analyst + predict_job scoring check
    analyst = AnalystAgent(gemini_api_key="", groq_api_key="")
    feats, _, _, _ = asyncio.run(analyst.analyze(agg_text, form_walk_result=res))
    ml = predict_job(feats.to_ml_dict())
    assert feats.payment_required == 1
    assert feats.registration_fee == 999.0
    assert ml["prediction"] == "Fraudulent"
    assert ml["risk_category"] == "High Risk"


def test_scenario_5_internship_certificate_fee_later_page(mock_servers):
    import asyncio

    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
    res, agg_text = asyncio.run(agent.investigate(f"{mock_servers['base1']}/certificate-fee"))
    assert res.steps_visited == 3
    assert res.hidden_fee_found is True
    assert res.payment_required is True
    assert res.fake_certificate_offer is True
    assert res.registration_fee == "₹499"
    assert res.form_walk_trace[2].risk_type == "CERTIFICATE_FEE"
    assert res.form_walk_trace[2].trap_detected is True
    assert res.screenshot_step == 3

    analyst = AnalystAgent(gemini_api_key="", groq_api_key="")
    feats, _, _, _ = asyncio.run(analyst.analyze(agg_text, form_walk_result=res))
    ml = predict_job(feats.to_ml_dict())
    assert feats.fake_certificate_offer == 1
    assert feats.payment_required == 1
    assert feats.registration_fee == 499.0
    assert ml["prediction"] == "Fraudulent"


def test_scenario_6_aadhaar_or_pan_privacy_risk(mock_servers):
    import asyncio

    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
    res, agg_text = asyncio.run(agent.investigate(f"{mock_servers['base1']}/aadhaar-pan"))
    assert res.hidden_fee_found is False
    assert res.payment_required is False
    assert res.sensitive_data_requested is True
    cats = {f.category for f in res.sensitive_data_findings}
    assert "AADHAAR" in cats
    assert "PAN" in cats
    assert res.form_walk_trace[0].status_state == "yellow"
    assert res.form_walk_trace[0].trap_detected is False

    # Single sensitive field should elevate privacy risk without falsely proving payment fraud
    res_single, _ = asyncio.run(agent.investigate(f"{mock_servers['base1']}/aadhaar-single"))
    assert res_single.hidden_fee_found is False
    assert res_single.sensitive_data_requested is True
    analyst = AnalystAgent(gemini_api_key="", groq_api_key="")
    feats, _, _, _ = asyncio.run(analyst.analyze(agg_text, form_walk_result=res))
    assert feats.payment_required == 0
    assert (feats.phishing_language_score or 0) >= 50.0


def test_scenario_7_otp_and_bank_credentials_immediate_stop(mock_servers):
    import asyncio

    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])

    res_otp, otp_text = asyncio.run(agent.investigate(f"{mock_servers['base1']}/otp-trap"))
    assert res_otp.sensitive_data_requested is True
    assert res_otp.hidden_fee_found is False
    assert res_otp.form_walk_trace[0].trap_detected is True
    assert res_otp.form_walk_trace[0].status_state == "red"
    assert res_otp.form_walk_trace[0].risk_type == "OTP_COLLECTION"
    assert res_otp.screenshot_base64 is not None

    res_bank, bank_text = asyncio.run(agent.investigate(f"{mock_servers['base1']}/bank-card-trap"))
    assert res_bank.sensitive_data_requested is True
    assert res_bank.form_walk_trace[0].trap_detected is True
    assert res_bank.form_walk_trace[0].status_state == "red"
    assert res_bank.screenshot_base64 is not None

    analyst = AnalystAgent(gemini_api_key="", groq_api_key="")
    feats, _, _, _ = asyncio.run(analyst.analyze(otp_text, form_walk_result=res_otp))
    ml = predict_job(feats.to_ml_dict())
    assert (feats.phishing_language_score or 0) >= 80.0
    assert ml["risk_category"] == "High Risk"


def test_scenario_8_legit_multistep_stops_at_final_submit(mock_servers):
    import asyncio

    mock_servers["state"]["submitted_paths"].clear()
    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
    res, agg_text = asyncio.run(agent.investigate(f"{mock_servers['base1']}/legit-multistep"))
    assert res.completed is True
    assert res.steps_visited == 2
    assert res.hidden_fee_found is False
    assert res.payment_required is False
    assert res.reached_final_submit is True
    assert mock_servers["state"]["submitted_paths"] == []
    assert all(s.status_state == "green" for s in res.form_walk_trace)

    analyst = AnalystAgent(gemini_api_key="", groq_api_key="")
    feats, _, _, _ = asyncio.run(analyst.analyze(agg_text, form_walk_result=res))
    assert feats.payment_required == 0
    assert (feats.registration_fee or 0) == 0


def test_max_steps_bounded_to_four(mock_servers):
    import asyncio

    events: list[tuple[str, int]] = []

    async def on_prog(stage: str, step: int):
        events.append((stage, step))

    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
    res, _ = asyncio.run(
        agent.investigate(f"{mock_servers['base1']}/six-steps", on_progress=on_prog)
    )
    assert res.steps_visited == MAX_STEPS == 4
    assert len(res.form_walk_trace) == 4
    # Progress events are strictly sequential and never fake Page > 4
    inspected_pages = [st for stg, st in events if stg.startswith("Inspecting Page")]
    assert inspected_pages == [1, 2, 3, 4]


def test_scenario_9_established_ats_read_only(mock_servers):
    import asyncio

    for url, expected_ats in [
        ("https://boards.greenhouse.io/openai/jobs/123", "greenhouse.io"),
        ("https://jobs.lever.co/example/abc", "lever.co"),
        ("https://acme.wd5.myworkdayjobs.com/en-US/Careers/job/123", "myworkdayjobs.com"),
        ("https://acme.workday.com/careers", "workday.com"),
        ("https://jobs.ashbyhq.com/linear/role", "ashbyhq.com"),
        ("https://jobs.smartrecruiters.com/Visa/743999", "smartrecruiters.com"),
    ]:
        flag, dom = is_ats_url(url)
        assert flag is True and dom == expected_ats

    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
    res, _ = asyncio.run(agent.investigate("https://boards.greenhouse.io/example/jobs/123"))
    assert res.enabled is False
    assert res.ats_protected is True
    assert res.ats_domain == "greenhouse.io"
    assert res.status == "ats_read_only"
    assert res.steps_visited == 0

    # Also verify non-ATS redirect to ATS switches cleanly to read-only
    res_redir, _ = asyncio.run(agent.investigate(f"{mock_servers['base1']}/redir-to-ats"))
    assert res_redir.ats_protected is True
    assert res_redir.ats_domain == "greenhouse.io"
    assert res_redir.status == "ats_read_only"


def test_scenario_10_captcha_protected_site(mock_servers):
    import asyncio

    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
    res, _ = asyncio.run(agent.investigate(f"{mock_servers['base1']}/captcha-gate"))
    assert res.completed is False
    assert res.status == "blocked"
    assert "CAPTCHA" in (res.status_reason or "")
    assert res.form_walk_trace[0].status_state == "gray"
    assert res.form_walk_trace[0].inspected is False


def test_scenario_11_external_redirects(mock_servers):
    import asyncio

    agent = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])

    # Redirect to secondary allowed origin still inspects landing page
    res_sec, _ = asyncio.run(
        agent.investigate(f"{mock_servers['base1']}/redir-to-safe-secondary")
    )
    assert res_sec.hidden_fee_found is True
    assert res_sec.registration_fee == "₹299"

    # Redirect to external payment gateway stops immediately
    res_gw, _ = asyncio.run(agent.investigate(f"{mock_servers['base1']}/redir-to-gateway"))
    assert res_gw.hidden_fee_found is True
    assert res_gw.payment_required is True
    assert res_gw.form_walk_trace[0].risk_type == "PAYMENT_GATEWAY"

    # Redirect to cloud metadata SSRF endpoint is blocked before connecting
    res_ssrf, _ = asyncio.run(
        agent.investigate(f"{mock_servers['base1']}/redir-to-ssrf-metadata")
    )
    assert res_ssrf.status == "blocked"
    assert res_ssrf.completed is False


def test_scenario_12_ssrf_blocks_localhost_and_private_ips(mock_servers):
    import asyncio

    malicious_urls = [
        "http://localhost:8000/api/health",
        f"{mock_servers['base1']}/internal-secret",  # Without allowed_test_origins, 127.0.0.1 is blocked!
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/admin",
        "http://172.16.0.5/internal",
        "http://192.168.1.1/",
        "http://[::1]:8000/",
        "http://2130706433/",  # Decimal 127.0.0.1
        "file:///etc/passwd",
        "javascript:alert(1)",
    ]

    agent = FormWalkerAgent()  # Production defaults (NO allowed_test_origins)
    mock_servers["state"]["internal_secret_hits"] = 0

    for bad_url in malicious_urls:
        chk = validate_url_ssrf(bad_url)
        assert chk.allowed is False, f"Expected SSRF block for {bad_url}"

        res, _ = asyncio.run(agent.investigate(bad_url))
        assert res.status == "blocked"
        assert res.completed is False

    assert mock_servers["state"]["internal_secret_hits"] == 0


# ---------------------------------------------------------------------------
# FastAPI Endpoint & Streaming Integration Tests
# ---------------------------------------------------------------------------


def test_api_analyze_contract_and_ssrf_and_stream(mock_servers, monkeypatch):
    # 1. Production SSRF check through /api/analyze (must block localhost/private IPs)
    with TestClient(app) as client:
        ssrf_resp = client.post(
            "/api/analyze",
            json={
                "mode": "url",
                "url": f"{mock_servers['base1']}/internal-secret",
                "deep_form_walk": True,
                "save_baseline": False,
            },
        )
        assert ssrf_resp.status_code == 200, ssrf_resp.text
        ssrf_data = ssrf_resp.json()
        assert ssrf_data["form_walk"]["status"] == "blocked"
        assert ssrf_data["form_walk"]["completed"] is False
        assert any("blocked" in w.lower() for w in ssrf_data["ml_result"]["warnings"])
        assert mock_servers["state"]["internal_secret_hits"] == 0

    # 2. Mocked local test origin allowed specifically for API E2E form walk & stream check
    orig_lr = orchestrator.link_reader
    orig_fw = orchestrator.form_walker
    orig_analyst = orchestrator.analyst
    try:
        orchestrator.link_reader = LinkReaderAgent(allowed_test_origins=mock_servers["origins"])
        orchestrator.form_walker = FormWalkerAgent(allowed_test_origins=mock_servers["origins"])
        orchestrator.analyst = AnalystAgent(gemini_api_key="", groq_api_key="")

        with TestClient(app) as client:
            # Deep walk enabled -> catches Page 3 ₹499 certificate fee
            resp = client.post(
                "/api/analyze",
                json={
                    "url": f"{mock_servers['base1']}/certificate-fee",
                    "deep_form_walk": True,
                    "save_baseline": False,
                },
            )
            assert resp.status_code == 200, resp.text
            data = resp.json()
            fw = data["form_walk"]
            assert fw["enabled"] is True
            assert fw["completed"] is True
            assert fw["steps_visited"] == 3
            assert fw["hidden_fee_found"] is True
            assert fw["payment_required"] is True
            assert fw["registration_fee"] == "₹499"
            assert fw["fake_certificate_offer"] is True
            assert fw["screenshot_step"] == 3
            assert fw["screenshot_base64"]
            assert len(fw["form_walk_trace"]) == 3
            assert fw["form_walk_trace"][2]["trap_detected"] is True
            assert data["ml_result"]["prediction"] == "Fraudulent"

            # Deep walk disabled -> skips multi-step walking
            resp_off = client.post(
                "/api/analyze",
                json={
                    "url": f"{mock_servers['base1']}/certificate-fee",
                    "deep_form_walk": False,
                    "save_baseline": False,
                },
            )
            assert resp_off.status_code == 200, resp_off.text
            fw_off = resp_off.json()["form_walk"]
            assert fw_off["enabled"] is False
            assert fw_off["status"] == "disabled"
            assert fw_off["steps_visited"] == 0

            # Streaming endpoint emits real progress stages + final result
            stream_resp = client.post(
                "/api/analyze/stream",
                json={
                    "url": f"{mock_servers['base1']}/custom-hidden-fee",
                    "deep_form_walk": True,
                    "save_baseline": False,
                },
            )
            assert stream_resp.status_code == 200
            events = [json.loads(line) for line in stream_resp.text.strip().splitlines() if line.strip()]
            prog_stages = [ev["stage"] for ev in events if ev["type"] == "progress"]
            assert "Connecting to application website" in prog_stages
            assert "Inspecting Page 1" in prog_stages
            assert "Inspecting Page 3" in prog_stages
            assert "Generating final risk assessment" in prog_stages
            result_evs = [ev for ev in events if ev["type"] == "result"]
            assert len(result_evs) == 1
            assert result_evs[0]["data"]["form_walk"]["registration_fee"] == "₹999"
    finally:
        orchestrator.link_reader = orig_lr
        orchestrator.form_walker = orig_fw
        orchestrator.analyst = orig_analyst
