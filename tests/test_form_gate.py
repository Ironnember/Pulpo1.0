import subprocess, sys, tempfile, os
ROOT = os.path.join(os.path.dirname(__file__), "..")
FORM = os.path.join(ROOT, "tools/form_gate/check_form.py")
LINK = os.path.join(ROOT, "tools/form_gate/check_link_account.py")

FULL = ("Austin, the evidence shows the scanner found more potential flaws than maintainers have patched, "
"because discovery now runs at machine scale while acceptance still requires human judgment. "
"The limit is that generated fixes are not trusted code until a named maintainer reviews the exact change and accepts it. "
"The boundary is that the public numbers are potential flaws, not proven exploited vulnerabilities, so we must not overclaim severity. "
"The next act is to verify the primary source before using the figures publicly, then frame Pulpo as the authorization receipt after discovery rather than another scanner.")

ACCOUNT = ("The CNBC reel shows Alex Karp telling Morgan Brennan that people still do not understand how big the AI cybersecurity problem is, and the thread underneath is mostly skeptical, which tells us the audience hears alarm without a mechanism they can act on. "
"Karp said the discussions are performative and that enterprise patching capabilities will not do the job, and that part is recorded from the reel audio rather than verified against a transcript CNBC published. "
"The curriculum for us is direct, because patching happens after the act and authorization happens before it, so the crown jewels he names are exactly the consequential acts that should never execute unsigned. "
"What this changes in our practice is framing, leading with the unsigned act in the prospect's own daily work instead of leading with the size of the danger. "
"The honest limit is that we cannot claim Karp endorses our layer or that any named enterprise lacks one, because that capability is unknown until examined. "
"The exact draft comment follows below with its send-gate checklist, and the next act is your tap to post it as written or hold it.")

def form(text, kind="consequential"):
    return subprocess.run([sys.executable, FORM, kind], input=text, text=True, capture_output=True)

def link(text):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write(text); path = f.name
    try:
        return subprocess.run([sys.executable, LINK, path], text=True, capture_output=True)
    finally:
        os.unlink(path)

def test_full_form_passes():
    r = form(FULL); assert r.returncode == 0 and "PASS" in r.stdout

def test_compressed_refused():
    r = form("Short answer. Grade 9. Done."); assert r.returncode == 1 and "REFUSE" in r.stdout

def test_keyword_exploit_refused():
    # One keyword ("because") satisfied the old combined check; hardened gate refuses.
    text = ("Because this matters a great deal and because the work is important and because everyone "
            "should care about it deeply today and tomorrow and the next day as well for many reasons "
            "that are obvious to anyone paying close attention to the situation at hand right now here.")
    r = form(text); assert r.returncode == 1 and "REFUSE" in r.stdout

def test_padding_refused():
    s = "The evidence shows this because the record is clear and verified. "
    r = form(s * 6); assert r.returncode == 1 and "REFUSE" in r.stdout

def test_missing_evidence_refused():
    text = ("Austin, the scanner found more potential flaws than maintainers have patched in recent months, "
            "because discovery now runs at machine scale while acceptance still requires human judgment every day. "
            "The limit is that generated fixes are not trusted code until a named maintainer reviews the exact change. "
            "The boundary is that the public numbers are potential flaws, not proven exploited vulnerabilities at all. "
            "The next act is to frame Pulpo as the authorization layer after discovery rather than another scanner.")
    r = form(text); assert r.returncode == 1 and "evidence" in r.stdout

def test_missing_limits_refused():
    text = ("Austin, the evidence shows the scanner found more potential flaws than maintainers have patched, "
            "because discovery now runs at machine scale while acceptance still requires human judgment every day. "
            "The record shows generated fixes need a named maintainer to review the exact change before acceptance. "
            "The verified numbers are potential flaws counted across many repositories over several recent months. "
            "The next act is to verify the primary source before using the figures publicly in any material.")
    r = form(text); assert r.returncode == 1 and "limits" in r.stdout

def test_missing_next_act_refused():
    text = FULL.replace("The next act is to verify", "Verification of").replace("then frame", "and framing")
    r = form(text); assert r.returncode == 1 and "next act" in r.stdout

def test_link_account_full_passes():
    r = link(ACCOUNT); assert r.returncode == 0 and "PASS" in r.stdout

def test_link_account_compressed_refused_any_surface():
    for surface in ("Threads", "LinkedIn", "Facebook", "Instagram"):
        r = link(f"{surface}: curriculum patching is after. Exact draft below, tap below.")
        assert r.returncode == 1 and "REFUSE" in r.stdout, surface

def test_threads_concise_outbound_full_account_passes():
    # Surface sets outbound length, never account depth: concise Threads draft + full account passes.
    outbound = "Patching is after. Authorization is before. Signed act, permanent receipt."
    assert len(outbound) <= 500
    r = link(ACCOUNT); assert r.returncode == 0 and "PASS" in r.stdout

def test_link_account_padding_refused():
    s = "The post shows the author said the thread teaches a lesson and the limit is unknown and the exact draft is next. "
    r = link(s * 6); assert r.returncode == 1 and "REFUSE" in r.stdout
