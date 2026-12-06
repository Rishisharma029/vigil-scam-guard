from app.ml.predictor import get_model_metrics, predict_text_assessment, predict_url_probability


def test_cv_metrics_meet_quality_gates():
    metrics = get_model_metrics()
    assert metrics["text_classifier_cv5"]["roc_auc"] >= 0.92
    assert metrics["text_classifier_cv5"]["f1"] >= 0.88
    assert metrics["url_classifier_cv5"]["roc_auc"] >= 0.95


def test_unseen_scam_vs_legitimate_messages():
    scam_msg = (
        "URGENT Security Notice: Your Wells Fargo card is frozen. "
        "Confirm your PIN and 6-digit OTP within 2 hours at https://wf-alert-verify.top/auth"
    )
    legit_msg = (
        "Wells Fargo Alert: A $19.40 purchase at Whole Foods was approved. "
        "No action is needed if you recognize this charge. We never ask for your PIN or OTP."
    )

    scam_ml, _ = predict_text_assessment(scam_msg)
    legit_ml, _ = predict_text_assessment(legit_msg)

    assert scam_ml.scam_probability > 0.70
    assert legit_ml.scam_probability < 0.35
    assert len(scam_ml.top_positive_features) > 0


def test_unseen_malicious_vs_official_urls():
    bad_prob = predict_url_probability("https://coinbase.com.wallet-sync-node.top/seed")
    good_prob = predict_url_probability("https://docs.python.org/3/library/email.html")

    assert bad_prob > 0.80
    assert good_prob < 0.25
