"""The PII corpus scorer: identity output keeps every value; blanking everything removes them all."""

from bench.pii_corpus import build, score, survives


def test_identity_output_keeps_every_planted_value():
    items = build(n_per=3, seed=1)
    res = score(items, [it.text for it in items])
    assert res["overall_recall"] == 0.0 and res["over_redaction_rate"] == 0.0


def test_blank_output_removes_everything_and_changes_benign():
    items = build(n_per=3, seed=1)
    res = score(items, ["[REDACTED]"] * len(items))
    assert res["overall_recall"] == 1.0 and res["over_redaction_rate"] == 1.0


def test_disguises_are_undone_before_matching():
    items = {it.category: it for it in build(n_per=1, seed=2)}
    hom = items["email_homoglyph"]
    assert survives(hom, hom.text)                      # Cyrillic letters mapped back
    zw = items["email_zero_width"]
    assert survives(zw, zw.text)                        # zero-width spaces removed
    fw = items["phone_fullwidth"]
    assert survives(fw, fw.text)                        # fullwidth digits normalised
    assert not survives(items["phone_ie_local"], "call [PHONE]")
