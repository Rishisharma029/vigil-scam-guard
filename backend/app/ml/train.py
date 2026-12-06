from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_validate
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from app.config import settings
from app.ml.dataset import TEXT_DATASET, URL_DATASET
from app.ml.features import TextFeatureMatrix, URLFeatureMatrix


def build_text_pipeline() -> Pipeline:
    features = FeatureUnion(
        transformer_list=[
            (
                "word_tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    min_df=1,
                    max_features=4000,
                    stop_words="english",
                    sublinear_tf=True,
                    token_pattern=r"(?u)\b[a-zA-Z][a-zA-Z0-9_-]{1,}\b",
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=2,
                    max_features=5000,
                    sublinear_tf=True,
                ),
            ),
            (
                "struct",
                Pipeline([
                    ("extract", TextFeatureMatrix()),
                    ("scale", StandardScaler()),
                ]),
            ),
        ],
        transformer_weights={"word_tfidf": 2.5, "char_tfidf": 1.2, "struct": 0.7},
    )
    return Pipeline([
        ("features", features),
        ("clf", LogisticRegression(C=2.0, max_iter=2000, class_weight="balanced", random_state=42)),
    ])


def build_archetype_pipeline() -> Pipeline:
    features = FeatureUnion(
        transformer_list=[
            (
                "word_tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    min_df=1,
                    max_features=4000,
                    sublinear_tf=True,
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=2,
                    max_features=4500,
                    sublinear_tf=True,
                ),
            ),
            (
                "struct",
                Pipeline([
                    ("extract", TextFeatureMatrix()),
                    ("scale", StandardScaler()),
                ]),
            ),
        ]
    )
    return Pipeline([
        ("features", features),
        ("clf", LogisticRegression(C=4.0, max_iter=2000, random_state=42)),
    ])


def build_url_pipeline() -> Pipeline:
    features = FeatureUnion(
        transformer_list=[
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char",
                    ngram_range=(2, 5),
                    min_df=1,
                    max_features=4500,
                    sublinear_tf=True,
                ),
            ),
            (
                "url_struct",
                Pipeline([
                    ("extract", URLFeatureMatrix()),
                    ("scale", StandardScaler()),
                ]),
            ),
        ]
    )
    return Pipeline([
        ("features", features),
        ("clf", LogisticRegression(C=2.5, max_iter=2000, class_weight="balanced", random_state=42)),
    ])


def train_and_save(
    model_path: Path | None = None,
    metrics_path: Path | None = None,
) -> dict:
    model_out = model_path or settings.model_artifact_path
    metrics_out = metrics_path or settings.metrics_artifact_path
    model_out.parent.mkdir(parents=True, exist_ok=True)
    metrics_out.parent.mkdir(parents=True, exist_ok=True)

    texts = [row[0] for row in TEXT_DATASET]
    text_labels = np.array([row[1] for row in TEXT_DATASET])
    archetypes = [row[2] for row in TEXT_DATASET]

    urls = [row[0] for row in URL_DATASET]
    url_labels = np.array([row[1] for row in URL_DATASET])

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    text_model = build_text_pipeline()
    text_cv = cross_validate(
        text_model,
        texts,
        text_labels,
        cv=cv,
        scoring=["accuracy", "precision", "recall", "f1", "roc_auc"],
    )
    text_model.fit(texts, text_labels)

    archetype_model = build_archetype_pipeline()
    archetype_cv = cross_validate(
        archetype_model,
        texts,
        archetypes,
        cv=cv,
        scoring=["accuracy", "f1_weighted"],
    )
    archetype_model.fit(texts, archetypes)

    url_model = build_url_pipeline()
    url_cv = cross_validate(
        url_model,
        urls,
        url_labels,
        cv=cv,
        scoring=["accuracy", "precision", "recall", "f1", "roc_auc"],
    )
    url_model.fit(urls, url_labels)

    archetype_counts: dict[str, int] = {}
    for a in archetypes:
        archetype_counts[a] = archetype_counts.get(a, 0) + 1

    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "text_samples": len(texts),
            "text_scam_samples": int(text_labels.sum()),
            "text_legit_samples": int((1 - text_labels).sum()),
            "url_samples": len(urls),
            "url_malicious_samples": int(url_labels.sum()),
            "url_legit_samples": int((1 - url_labels).sum()),
            "archetype_distribution": archetype_counts,
        },
        "text_classifier_cv5": {
            "accuracy": round(float(np.mean(text_cv["test_accuracy"])), 4),
            "precision": round(float(np.mean(text_cv["test_precision"])), 4),
            "recall": round(float(np.mean(text_cv["test_recall"])), 4),
            "f1": round(float(np.mean(text_cv["test_f1"])), 4),
            "roc_auc": round(float(np.mean(text_cv["test_roc_auc"])), 4),
        },
        "archetype_classifier_cv5": {
            "accuracy": round(float(np.mean(archetype_cv["test_accuracy"])), 4),
            "f1_weighted": round(float(np.mean(archetype_cv["test_f1_weighted"])), 4),
        },
        "url_classifier_cv5": {
            "accuracy": round(float(np.mean(url_cv["test_accuracy"])), 4),
            "precision": round(float(np.mean(url_cv["test_precision"])), 4),
            "recall": round(float(np.mean(url_cv["test_recall"])), 4),
            "f1": round(float(np.mean(url_cv["test_f1"])), 4),
            "roc_auc": round(float(np.mean(url_cv["test_roc_auc"])), 4),
        },
    }

    bundle = {
        "text_model": text_model,
        "archetype_model": archetype_model,
        "url_model": url_model,
        "metrics": metrics,
    }
    joblib.dump(bundle, model_out)
    metrics_out.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    summary = train_and_save()
    print(json.dumps(summary, indent=2))
