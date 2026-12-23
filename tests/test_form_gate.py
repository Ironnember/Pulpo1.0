import subprocess,sys
def run(text):
    return subprocess.run([sys.executable,'tools/form_gate/check_form.py','research'],input=text,text=True,capture_output=True)
def test_compressed_refused():
    r=run('Short answer. Grade 9. Done.')
    assert r.returncode==1 and 'REFUSE' in r.stdout
def test_full_passes():
    text='Austin, the evidence shows the scanner found more potential flaws than maintainers have patched, because discovery now runs at machine scale while acceptance still requires human judgment. The limit is that generated fixes are not trusted code until a named maintainer reviews the exact change and accepts it. The boundary is that the public numbers are potential flaws, not proven exploited vulnerabilities, so we must not overclaim severity. The next act is to verify the primary source before using the figures publicly, then frame Pulpo as the authorization receipt after discovery rather than another scanner.'
    r=run(text)
    assert r.returncode==0 and 'PASS' in r.stdout
