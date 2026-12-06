from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

import joblib
import numpy as np

from app.config import settings
from app.ml.train import train_and_save
from app.schemas import ArchetypeMatch, FeatureAttribution, MLAssessment


@lru_cache(maxsize=1)
def get_model_bundle() -> dict[str, Any]:
    if not settings.model_artifact_path.exists():
        train_and_save()
    return joblib.load(settings.model_artifact_path)


def get_model_metrics() -> dict[str, Any]:
    if not settings.metrics_artifact_path.exists():
        return train_and_save()
    return json.loads(settings.metrics_artifact_path.read_text(encoding="utf-8"))


def predict_text_assessment(text: str, url_prob: float | None = None) -> tuple[MLAssessment, list[ArchetypeMatch]]:
    bundle = get_model_bundle()
    text_model = bundle["text_model"]
    archetype_model = bundle["archetype_model"]

    scam_prob = float(text_model.predict_proba([text])[0][1])

    # Extract exact word-level linear feature attributions from word_tfidf slice
    features_union = text_model.named_steps["features"]
    clf = text_model.named_steps["clf"]
    word_vec = features_union.transformer_list[0][1]

    word_matrix = word_vec.transform([text])
    n_word = len(word_vec.get_feature_names_out())
    word_coefs = clf.coef_[0][:n_word]
    feature_names = word_vec.get_feature_names_out()

    indices = word_matrix.nonzero()[1]
    attributions: list[FeatureAttribution] = []
    for idx in indices:
        val = float(word_matrix[0, idx])
        coef = float(word_coefs[idx])
        contrib = val * coef
        term = str(feature_names[idx])
        if len(term) < 2 or term.isdigit():
            continue
        attributions.append(
            FeatureAttribution(
                term=term,
                weight=round(coef, 3),
                contribution=round(contrib, 4),
            )
        )

    pos_features = sorted(
        [a for a in attributions if a.contribution > 0.005],
        key=lambda x: x.contribution,
        reverse=True,
    )[:6]
    neg_features = sorted(
        [a for a in attributions if a.contribution < -0.005],
        key=lambda x: x.contribution,
    )[:4]

    # Archetype multi-class predictions
    arch_probs = archetype_model.predict_proba([text])[0]
    arch_classes = archetype_model.classes_
    arch_pairs = sorted(
        zip(arch_classes, arch_probs),
        key=lambda pair: float(pair[1]),
        reverse=True,
    )
    archetype_matches = [
        ArchetypeMatch(archetype=str(name), score=int(round(float(prob) * 100)))
        for name, prob in arch_pairs[:4]
    ]

    ml_assessment = MLAssessment(
        scam_probability=round(scam_prob, 4),
        url_probability=round(url_prob, 4) if url_prob is not None else None,
        top_positive_features=pos_features,
        top_mitigating_features=neg_features,
    )
    return ml_assessment, archetype_matches


def predict_url_probability(url: str) -> float:
    bundle = get_model_bundle()
    url_model = bundle["url_model"]
    return float(url_model.predict_proba([url])[0][1])
