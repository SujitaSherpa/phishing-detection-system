"""
Final Hybrid Semi-Supervised Phishing Detection Model

Uses:
- word-level comprehensive branch
- word-level body branch
- character-level subject branch
- character-level body branch
- semi-supervised learning with pseudo-labeling
"""

import os
import json
import pickle
import warnings

import numpy as np
import pandas as pd
from tensorflow.keras.models import Model # pyright: ignore[reportMissingModuleSource]
from tensorflow.keras.layers import Dense, LSTM, Dropout, Embedding, Input, Concatenate # type: ignore
from tensorflow.keras.preprocessing.text import Tokenizer # type: ignore
from tensorflow.keras.preprocessing.sequence import pad_sequences # type: ignore
from tensorflow.keras.callbacks import EarlyStopping, ModelCheckpoint # type: ignore
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
)

warnings.filterwarnings("ignore")

print("=" * 80)
print("FINAL HYBRID SEMI-SUPERVISED PHISHING DETECTOR")
print("=" * 80)

MODELS_FOLDER = "models"
PREPROCESSED_FOLDER = "data/preprocessed"
os.makedirs(MODELS_FOLDER, exist_ok=True)


def load_csv(filename: str) -> pd.DataFrame:
    path = os.path.join(PREPROCESSED_FOLDER, filename)
    if not os.path.exists(path):
        raise FileNotFoundError(f"File not found: {path}")
    return pd.read_csv(path)


def clean_text(text) -> str:
    return str(text).lower().strip() if pd.notna(text) else ""


def build_text_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()

    required_cols = ["subject", "from", "to", "reply_to", "body", "date", "label"]
    for col in required_cols:
        if col not in df.columns:
            raise KeyError(f"Missing required column: {col}")

    df["subject_clean"] = df["subject"].apply(clean_text)
    df["from_clean"] = df["from"].apply(clean_text)
    df["to_clean"] = df["to"].apply(clean_text)
    df["reply_to_clean"] = df["reply_to"].apply(clean_text)
    df["body_clean"] = df["body"].apply(clean_text)
    df["date_clean"] = df["date"].apply(clean_text)

    df["comprehensive_text"] = (
        "SUBJECT: " + df["subject_clean"]
        + " FROM: " + df["from_clean"]
        + " TO: " + df["to_clean"]
        + " REPLYTO: " + df["reply_to_clean"]
        + " BODY: " + df["body_clean"]
        + " DATE: " + df["date_clean"]
    )

    df["body_only"] = df["body_clean"]
    df["char_subject"] = df["subject_clean"]
    df["char_body"] = df["body_clean"]
    df["label"] = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int)

    return df.reset_index(drop=True)


def print_class_counts(name: str, y: np.ndarray) -> None:
    legit = int((y == 0).sum())
    phish = int((y == 1).sum())
    print(f"{name}: {len(y):,}")
    print(f"  Legitimate: {legit:,}")
    print(f"  Phishing:   {phish:,}")


def save_tokenizer(tokenizer, filename: str) -> None:
    with open(os.path.join(MODELS_FOLDER, filename), "wb") as f:
        pickle.dump(tokenizer, f)


def build_word_tokenizer(train_texts, num_words: int, filename: str):
    tokenizer = Tokenizer(num_words=num_words, oov_token="<OOV>")
    tokenizer.fit_on_texts(train_texts)
    save_tokenizer(tokenizer, filename)
    return tokenizer


def build_char_tokenizer(train_texts, num_words: int, filename: str):
    tokenizer = Tokenizer(num_words=num_words, char_level=True, oov_token="<OOV>")
    tokenizer.fit_on_texts(train_texts)
    save_tokenizer(tokenizer, filename)
    return tokenizer


def encode_texts(tokenizer, texts, maxlen: int):
    sequences = tokenizer.texts_to_sequences(texts)
    return pad_sequences(sequences, maxlen=maxlen, padding="post", truncating="post")


def build_hybrid_model(
    vocab_size_comp: int,
    maxlen_comp: int,
    vocab_size_body: int,
    maxlen_body: int,
    vocab_size_char_subject: int,
    maxlen_char_subject: int,
    vocab_size_char_body: int,
    maxlen_char_body: int,
) -> Model:
    # word-level comprehensive branch
    input_comp = Input(shape=(maxlen_comp,), name="comprehensive_input")
    emb_comp = Embedding(vocab_size_comp, 128, name="comp_embedding")(input_comp)
    lstm_comp_1 = LSTM(64, return_sequences=True, name="comp_lstm_1")(emb_comp)
    drop_comp_1 = Dropout(0.3, name="comp_dropout_1")(lstm_comp_1)
    lstm_comp_2 = LSTM(32, name="comp_lstm_2")(drop_comp_1)
    drop_comp_2 = Dropout(0.3, name="comp_dropout_2")(lstm_comp_2)

    # word-level body branch
    input_body = Input(shape=(maxlen_body,), name="body_word_input")
    emb_body = Embedding(vocab_size_body, 128, name="body_embedding")(input_body)
    lstm_body_1 = LSTM(32, return_sequences=True, name="body_lstm_1")(emb_body)
    drop_body_1 = Dropout(0.3, name="body_dropout_1")(lstm_body_1)
    lstm_body_2 = LSTM(16, name="body_lstm_2")(drop_body_1)
    drop_body_2 = Dropout(0.3, name="body_dropout_2")(lstm_body_2)

    # character-level subject branch
    input_char_subject = Input(shape=(maxlen_char_subject,), name="subject_char_input")
    emb_char_subject = Embedding(
        vocab_size_char_subject, 32, name="subject_char_embedding"
    )(input_char_subject)
    lstm_char_subject_1 = LSTM(
        32, return_sequences=True, name="subject_char_lstm_1"
    )(emb_char_subject)
    drop_char_subject_1 = Dropout(
        0.2, name="subject_char_dropout_1"
    )(lstm_char_subject_1)
    lstm_char_subject_2 = LSTM(16, name="subject_char_lstm_2")(drop_char_subject_1)
    drop_char_subject_2 = Dropout(
        0.2, name="subject_char_dropout_2"
    )(lstm_char_subject_2)

    # character-level body branch
    input_char_body = Input(shape=(maxlen_char_body,), name="body_char_input")
    emb_char_body = Embedding(
        vocab_size_char_body, 32, name="body_char_embedding"
    )(input_char_body)
    lstm_char_body_1 = LSTM(32, return_sequences=True, name="body_char_lstm_1")(
        emb_char_body
    )
    drop_char_body_1 = Dropout(0.2, name="body_char_dropout_1")(lstm_char_body_1)
    lstm_char_body_2 = LSTM(16, name="body_char_lstm_2")(drop_char_body_1)
    drop_char_body_2 = Dropout(0.2, name="body_char_dropout_2")(lstm_char_body_2)

    merged = Concatenate(name="merged_features")(
        [drop_comp_2, drop_body_2, drop_char_subject_2, drop_char_body_2]
    )

    dense_1 = Dense(64, activation="relu", name="dense_1")(merged)
    drop_1 = Dropout(0.3, name="dense_dropout_1")(dense_1)
    dense_2 = Dense(32, activation="relu", name="dense_2")(drop_1)
    drop_2 = Dropout(0.2, name="dense_dropout_2")(dense_2)
    output = Dense(1, activation="sigmoid", name="output")(drop_2)

    model = Model(
        inputs=[input_comp, input_body, input_char_subject, input_char_body],
        outputs=output,
    )
    model.compile(loss="binary_crossentropy", optimizer="adam", metrics=["accuracy"])
    return model


# load train, validation, and test datasets
try:
    train_df = build_text_columns(load_csv("train_dataset.csv"))
    val_df = build_text_columns(load_csv("validation_dataset.csv"))
    test_df = build_text_columns(load_csv("test_dataset.csv"))
except Exception as e:
    print(f"ERROR LOADING DATA: {e}")
    raise SystemExit(1)

print("Loaded datasets successfully")
print(f"  Train:      {len(train_df):,}")
print(f"  Validation: {len(val_df):,}")
print(f"  Test:       {len(test_df):,}")

# split the training set into labeled and unlabeled parts
labeled_ratio = 0.6

train_labeled_df, train_unlabeled_df = train_test_split(
    train_df,
    train_size=labeled_ratio,
    random_state=42,
    stratify=train_df["label"],
)

train_labeled_df = train_labeled_df.reset_index(drop=True)
train_unlabeled_df = train_unlabeled_df.reset_index(drop=True)

print("\nSemi-supervised split")
print_class_counts("Labeled train", train_labeled_df["label"].values)
print_class_counts("Unlabeled train", train_unlabeled_df["label"].values)
print_class_counts("Validation", val_df["label"].values)
print_class_counts("Test", test_df["label"].values)

# tokenizer settings
vocab_size_comp = 15000
maxlen_comp = 300

vocab_size_body = 10000
maxlen_body = 200

vocab_size_char_subject = 100
maxlen_char_subject = 200

vocab_size_char_body = 100
maxlen_char_body = 500

# fit tokenizers only on the training dataset
comp_tokenizer = build_word_tokenizer(
    train_df["comprehensive_text"].tolist(),
    num_words=vocab_size_comp,
    filename="tokenizer_comprehensive.pkl",
)

body_tokenizer = build_word_tokenizer(
    train_df["body_only"].tolist(),
    num_words=vocab_size_body,
    filename="tokenizer_body.pkl",
)

char_subject_tokenizer = build_char_tokenizer(
    train_df["char_subject"].tolist(),
    num_words=vocab_size_char_subject,
    filename="tokenizer_char_subject.pkl",
)

char_body_tokenizer = build_char_tokenizer(
    train_df["char_body"].tolist(),
    num_words=vocab_size_char_body,
    filename="tokenizer_char_body.pkl",
)

print("\nTokenizers created and saved")
print(f"  Comprehensive word vocab limit: {vocab_size_comp}")
print(f"  Body word vocab limit:          {vocab_size_body}")
print(f"  Subject char vocab limit:       {vocab_size_char_subject}")
print(f"  Body char vocab limit:          {vocab_size_char_body}")

# encode labeled data
X_comp_labeled = encode_texts(
    comp_tokenizer, train_labeled_df["comprehensive_text"].tolist(), maxlen_comp
)
X_body_labeled = encode_texts(
    body_tokenizer, train_labeled_df["body_only"].tolist(), maxlen_body
)
X_char_subject_labeled = encode_texts(
    char_subject_tokenizer,
    train_labeled_df["char_subject"].tolist(),
    maxlen_char_subject,
)
X_char_body_labeled = encode_texts(
    char_body_tokenizer,
    train_labeled_df["char_body"].tolist(),
    maxlen_char_body,
)
y_labeled = train_labeled_df["label"].values

# encode unlabeled data
X_comp_unlabeled = encode_texts(
    comp_tokenizer, train_unlabeled_df["comprehensive_text"].tolist(), maxlen_comp
)
X_body_unlabeled = encode_texts(
    body_tokenizer, train_unlabeled_df["body_only"].tolist(), maxlen_body
)
X_char_subject_unlabeled = encode_texts(
    char_subject_tokenizer,
    train_unlabeled_df["char_subject"].tolist(),
    maxlen_char_subject,
)
X_char_body_unlabeled = encode_texts(
    char_body_tokenizer,
    train_unlabeled_df["char_body"].tolist(),
    maxlen_char_body,
)

# encode validation data
X_comp_val = encode_texts(
    comp_tokenizer, val_df["comprehensive_text"].tolist(), maxlen_comp
)
X_body_val = encode_texts(
    body_tokenizer, val_df["body_only"].tolist(), maxlen_body
)
X_char_subject_val = encode_texts(
    char_subject_tokenizer, val_df["char_subject"].tolist(), maxlen_char_subject
)
X_char_body_val = encode_texts(
    char_body_tokenizer, val_df["char_body"].tolist(), maxlen_char_body
)
y_val = val_df["label"].values

# encode test data
X_comp_test = encode_texts(
    comp_tokenizer, test_df["comprehensive_text"].tolist(), maxlen_comp
)
X_body_test = encode_texts(
    body_tokenizer, test_df["body_only"].tolist(), maxlen_body
)
X_char_subject_test = encode_texts(
    char_subject_tokenizer, test_df["char_subject"].tolist(), maxlen_char_subject
)
X_char_body_test = encode_texts(
    char_body_tokenizer, test_df["char_body"].tolist(), maxlen_char_body
)
y_test = test_df["label"].values

print("\nEncoded datasets ready")
print(f"  Labeled train:   {len(y_labeled):,}")
print(f"  Unlabeled train: {len(X_comp_unlabeled):,}")
print(f"  Validation:      {len(y_val):,}")
print(f"  Test:            {len(y_test):,}")

# build the model
model = build_hybrid_model(
    vocab_size_comp=vocab_size_comp,
    maxlen_comp=maxlen_comp,
    vocab_size_body=vocab_size_body,
    maxlen_body=maxlen_body,
    vocab_size_char_subject=vocab_size_char_subject,
    maxlen_char_subject=maxlen_char_subject,
    vocab_size_char_body=vocab_size_char_body,
    maxlen_char_body=maxlen_char_body,
)

print("\nModel built successfully")
model.summary()

checkpoint_path = os.path.join(MODELS_FOLDER, "hybrid_semi_supervised_model.keras")

early_stop_phase1 = EarlyStopping(
    monitor="val_loss",
    patience=2,
    restore_best_weights=True,
)

checkpoint = ModelCheckpoint(
    checkpoint_path,
    monitor="val_accuracy",
    save_best_only=True,
    mode="max",
    verbose=1,
)

# first train on labeled data
history1 = model.fit(
    [X_comp_labeled, X_body_labeled, X_char_subject_labeled, X_char_body_labeled],
    y_labeled,
    epochs=8,
    batch_size=32,
    validation_data=(
        [X_comp_val, X_body_val, X_char_subject_val, X_char_body_val],
        y_val,
    ),
    callbacks=[early_stop_phase1, checkpoint],
    verbose=1,
)

# generate pseudo-labels for the unlabeled data
print("\nGenerating pseudo-labels for unlabeled data...")

unlabeled_probs = model.predict(
    [X_comp_unlabeled, X_body_unlabeled, X_char_subject_unlabeled, X_char_body_unlabeled],
    verbose=1,
).flatten()

unlabeled_preds = (unlabeled_probs > 0.5).astype(int)

confidence_threshold = 0.90
high_confidence_mask = (
    (unlabeled_probs >= confidence_threshold)
    | (unlabeled_probs <= (1 - confidence_threshold))
)

X_comp_pseudo = X_comp_unlabeled[high_confidence_mask]
X_body_pseudo = X_body_unlabeled[high_confidence_mask]
X_char_subject_pseudo = X_char_subject_unlabeled[high_confidence_mask]
X_char_body_pseudo = X_char_body_unlabeled[high_confidence_mask]
y_pseudo = unlabeled_preds[high_confidence_mask]

print(f"High-confidence pseudo-labeled samples: {len(y_pseudo):,} / {len(unlabeled_preds):,}")
print(f"  Pseudo-legitimate: {(y_pseudo == 0).sum():,}")
print(f"  Pseudo-phishing:   {(y_pseudo == 1).sum():,}")

# retrain using labeled and pseudo-labeled data together
if len(y_pseudo) > 0:
    X_comp_combined = np.vstack([X_comp_labeled, X_comp_pseudo])
    X_body_combined = np.vstack([X_body_labeled, X_body_pseudo])
    X_char_subject_combined = np.vstack([X_char_subject_labeled, X_char_subject_pseudo])
    X_char_body_combined = np.vstack([X_char_body_labeled, X_char_body_pseudo])
    y_combined = np.hstack([y_labeled, y_pseudo])

    print(f"Combined training samples: {len(y_combined):,}")
    print(f"  Original labeled: {len(y_labeled):,}")
    print(f"  Pseudo-labeled:   {len(y_pseudo):,}")

    early_stop_phase3 = EarlyStopping(
        monitor="val_loss",
        patience=3,
        restore_best_weights=True,
    )

    history2 = model.fit(
        [X_comp_combined, X_body_combined, X_char_subject_combined, X_char_body_combined],
        y_combined,
        epochs=8,
        batch_size=32,
        validation_data=(
            [X_comp_val, X_body_val, X_char_subject_val, X_char_body_val],
            y_val,
        ),
        callbacks=[early_stop_phase3, checkpoint],
        verbose=1,
    )
else:
    X_comp_combined = X_comp_labeled
    X_body_combined = X_body_labeled
    X_char_subject_combined = X_char_subject_labeled
    X_char_body_combined = X_char_body_labeled
    y_combined = y_labeled
    history2 = None
    print("No high-confidence pseudo-labels found. Skipping self-training phase.")

# evaluate on the test set
pred_probs = model.predict(
    [X_comp_test, X_body_test, X_char_subject_test, X_char_body_test],
    verbose=0,
).flatten()

pred = (pred_probs > 0.5).astype(int)

accuracy = accuracy_score(y_test, pred)
precision = precision_score(y_test, pred, zero_division=0)
recall = recall_score(y_test, pred, zero_division=0)
f1 = f1_score(y_test, pred, zero_division=0)

try:
    auc = roc_auc_score(y_test, pred_probs)
except ValueError:
    auc = float("nan")
    print("WARNING: AUC could not be computed.")

cm = confusion_matrix(y_test, pred)

if cm.shape == (2, 2):
    tn, fp, fn, tp = cm.ravel()
else:
    tn = fp = fn = tp = 0

fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

print("\nFinal evaluation on test set")
print(f"Accuracy:  {accuracy * 100:.2f}%")
print(f"Precision: {precision * 100:.2f}%")
print(f"Recall:    {recall * 100:.2f}%")
print(f"F1-Score:  {f1:.4f}")
print(f"AUC:       {auc:.4f}")

print("\nConfusion Matrix:")
print(f"  TN: {tn:,} (Legitimate)")
print(f"  FP: {fp:,} (False alarm)")
print(f"  FN: {fn:,} (Missed phishing)")
print(f"  TP: {tp:,} (Caught phishing)")
print(f"  False Positive Rate: {fpr * 100:.2f}%")
print(f"  False Negative Rate: {fnr * 100:.2f}%")

# save metadata about the trained model
metadata = {
    "model_type": "Hybrid Semi-Supervised LSTM",
    "description": "Word-level + character-level hybrid phishing detector using pseudo-labeling",
    "training_type": "semi_supervised",
    "training_approach": "Phase 1: labeled training | Phase 2: pseudo-labeling | Phase 3: self-training",
    "branches": [
        "word_level_comprehensive_text",
        "word_level_body_text",
        "character_level_subject_text",
        "character_level_body_text",
    ],
    "features_in_comprehensive_text": ["subject", "from", "to", "reply_to", "body", "date"],
    "labeled_ratio_within_train": float(labeled_ratio),
    "unlabeled_ratio_within_train": float(1 - labeled_ratio),
    "pseudo_labeling_confidence_threshold": float(confidence_threshold),
    "tokenizer_fit_scope": "train_dataset_only",
    "labeled_training_samples": int(len(y_labeled)),
    "pseudo_labeled_samples": int(len(y_pseudo)),
    "total_training_samples_after_self_training": int(len(y_combined)),
    "validation_samples": int(len(y_val)),
    "test_samples": int(len(y_test)),
    "max_lengths": {
        "comprehensive_word": int(maxlen_comp),
        "body_word": int(maxlen_body),
        "subject_char": int(maxlen_char_subject),
        "body_char": int(maxlen_char_body),
    },
    "vocab_sizes": {
        "comprehensive_word": int(vocab_size_comp),
        "body_word": int(vocab_size_body),
        "subject_char": int(vocab_size_char_subject),
        "body_char": int(vocab_size_char_body),
    },
    "test_accuracy": float(accuracy),
    "test_precision": float(precision),
    "test_recall": float(recall),
    "test_f1_score": float(f1),
    "test_auc": float(auc) if not np.isnan(auc) else None,
    "false_positive_rate": float(fpr),
    "false_negative_rate": float(fnr),
    "threshold": 0.5,
    "confusion_matrix": {
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
    },
}

metadata_path = os.path.join(MODELS_FOLDER, "metadata.json")
with open(metadata_path, "w", encoding="utf-8") as f:
    json.dump(metadata, f, indent=2)

print("\nMetadata saved")

print("\nTraining complete")
print("Saved files:")
print(f"  {checkpoint_path}")
print(f"  {os.path.join(MODELS_FOLDER, 'tokenizer_comprehensive.pkl')}")
print(f"  {os.path.join(MODELS_FOLDER, 'tokenizer_body.pkl')}")
print(f"  {os.path.join(MODELS_FOLDER, 'tokenizer_char_subject.pkl')}")
print(f"  {os.path.join(MODELS_FOLDER, 'tokenizer_char_body.pkl')}")
print(f"  {metadata_path}")

print("\nTraining Summary:")
print(f"  Labeled train used:   {len(y_labeled):,}")
print(f"  Pseudo-labeled used:  {len(y_pseudo):,}")
print(f"  Final train total:    {len(y_combined):,}")
print(f"  Validation samples:   {len(y_val):,}")
print(f"  Test samples:         {len(y_test):,}")

print("\nFinal Scores:")
print(f"  Accuracy:        {accuracy * 100:.2f}%")
print(f"  Precision:       {precision * 100:.2f}%")
print(f"  Recall:          {recall * 100:.2f}%")
print(f"  F1-Score:        {f1:.4f}")
print(f"  False Positives: {fpr * 100:.2f}%")
