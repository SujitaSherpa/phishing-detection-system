"""
Phishing Detection - Data Preprocessing
Loads, cleans, and merges all datasets into unified format
"""

import pandas as pd
import os
from datetime import datetime
import json
from sklearn.model_selection import train_test_split

RAW_FOLDER = "data/raw"
PROCESSED_FOLDER = "data/preprocessed"
os.makedirs(PROCESSED_FOLDER, exist_ok=True)

print("=" * 80)
print("PHISHING DETECTION - DATA PREPROCESSING")
print("=" * 80)
print(f"\nRaw folder: {RAW_FOLDER}")
print(f"Output folder: {PROCESSED_FOLDER}")

all_data = []

# short.csv
print("\nProcessing short.csv...")
try:
    df = pd.read_csv(os.path.join(RAW_FOLDER, "short.csv"))
    print(f"  Rows: {len(df):,}")
    processed = pd.DataFrame({
        'from': df['from'].fillna(''),
        'to': '',
        'subject': df['subject'].fillna(''),
        'body': df['body'].fillna(''),
        'reply_to': df['reply_to'].fillna(''),
        'cc': '',
        'bcc': '',
        'date': '',
        'label': df['label']
    })
    all_data.append(processed)
    print(f"  Added {len(processed):,} | Legit: {(processed['label']==0).sum()} | Phishing: {(processed['label']==1).sum()}")
except Exception as e:
    print(f"  Error: {e}")

# CEAS_08.csv
print("\nProcessing CEAS_08.csv...")
try:
    df = pd.read_csv(os.path.join(RAW_FOLDER, "CEAS_08.csv"))
    print(f"  Rows: {len(df):,}")
    processed = pd.DataFrame({
        'from': df['sender'].fillna(''),
        'to': df['receiver'].fillna(''),
        'subject': df['subject'].fillna(''),
        'body': df['body'].fillna(''),
        'reply_to': '',
        'cc': '',
        'bcc': '',
        'date': df['date'].fillna(''),
        'label': df['label']
    })
    all_data.append(processed)
    print(f"  Added {len(processed):,}")
except Exception as e:
    print(f"  Error: {e}")

# Enron.csv
print("\nProcessing Enron.csv...")
try:
    df = pd.read_csv(os.path.join(RAW_FOLDER, "Enron.csv"))
    print(f"  Rows: {len(df):,}")
    processed = pd.DataFrame({
        'from': '',
        'to': '',
        'subject': df['subject'].fillna(''),
        'body': df['body'].fillna(''),
        'reply_to': '',
        'cc': '',
        'bcc': '',
        'date': '',
        'label': df['label']
    })
    all_data.append(processed)
    print(f"  Added {len(processed):,}")
except Exception as e:
    print(f"  Error: {e}")

# Ling.csv
print("\nProcessing Ling.csv...")
try:
    df = pd.read_csv(os.path.join(RAW_FOLDER, "Ling.csv"))
    print(f"  Rows: {len(df):,}")
    processed = pd.DataFrame({
        'from': '',
        'to': '',
        'subject': df['subject'].fillna(''),
        'body': df['body'].fillna(''),
        'reply_to': '',
        'cc': '',
        'bcc': '',
        'date': '',
        'label': df['label']
    })
    all_data.append(processed)
    print(f"  Added {len(processed):,}")
except Exception as e:
    print(f"  Error: {e}")

# Nigerian_Fraud.csv — all rows are phishing, label hardcoded to 1
print("\nProcessing Nigerian_Fraud.csv...")
try:
    df = pd.read_csv(os.path.join(RAW_FOLDER, "Nigerian_Fraud.csv"))
    print(f"  Rows: {len(df):,}")
    processed = pd.DataFrame({
        'from': df['sender'].fillna(''),
        'to': df['receiver'].fillna(''),
        'subject': df['subject'].fillna(''),
        'body': df['body'].fillna(''),
        'reply_to': '',
        'cc': '',
        'bcc': '',
        'date': df['date'].fillna(''),
        'label': 1
    })
    all_data.append(processed)
    print(f"  Added {len(processed):,} (all phishing)")
except Exception as e:
    print(f"  Error: {e}")

# legit.csv — filter rows with missing/empty labels before processing
print("\nProcessing legit.csv...")
try:
    df = pd.read_csv(os.path.join(RAW_FOLDER, "legit.csv"))
    print(f"  Rows: {len(df):,}")
    df = df[df['label'].notna() & (df['label'] != '')]
    processed = pd.DataFrame({
        'from': df['from'].fillna(''),
        'to': df['to'].fillna(''),
        'subject': df['subject'].fillna(''),
        'body': df['body'].fillna(''),
        'reply_to': df['reply_to'].fillna(''),
        'cc': df['cc'].fillna(''),
        'bcc': df['bcc'].fillna(''),
        'date': df['date'].fillna(''),
        'label': df['label'].astype(int)
    })
    all_data.append(processed)
    print(f"  Added {len(processed):,}")
except Exception as e:
    print(f"  Error: {e}")

# phishing_legit_dataset_KD_10000.csv — no subject column, use first 100 chars of text as subject
print("\nProcessing phishing_legit_dataset_KD_10000.csv...")
try:
    df = pd.read_csv(os.path.join(RAW_FOLDER, "phishing_legit_dataset_KD_10000.csv"))
    print(f"  Rows: {len(df):,}")
    processed = pd.DataFrame({
        'from': '',
        'to': '',
        'subject': df['text'].fillna('').str[:100],
        'body': df['text'].fillna(''),
        'reply_to': '',
        'cc': '',
        'bcc': '',
        'date': '',
        'label': df['label']
    })
    all_data.append(processed)
    print(f"  Added {len(processed):,}")
except Exception as e:
    print(f"  Error: {e}")

# spam_dataset.csv
print("\nProcessing spam_dataset.csv...")
try:
    df = pd.read_csv(os.path.join(RAW_FOLDER, "spam_dataset.csv"))
    print(f"  Rows: {len(df):,}")
    processed = pd.DataFrame({
        'from': '',
        'to': '',
        'subject': '',
        'body': df['message_content'].fillna(''),
        'reply_to': '',
        'cc': '',
        'bcc': '',
        'date': '',
        'label': df['is_spam']
    })
    all_data.append(processed)
    print(f"  Added {len(processed):,}")
except Exception as e:
    print(f"  Error: {e}")

# Abort if no datasets loaded
if not all_data:
    print("ERROR: No datasets loaded. Check your data/raw folder.")
    exit(1)

print("\n" + "=" * 80)
print("MERGING DATASETS")
print("=" * 80)

merged_df = pd.concat(all_data, ignore_index=True)
print(f"\nTotal rows before cleaning: {len(merged_df):,}")

def clean_text(text):
    if pd.isna(text):
        return ''
    text = str(text).replace('\x00', '')
    # Keep printable chars and standard whitespace
    text = ''.join(char for char in text if ord(char) >= 32 or char in '\n\r\t')
    return text.strip()

print("Cleaning text fields...")
for col in ['from', 'to', 'subject', 'body', 'reply_to', 'cc', 'bcc', 'date']:
    merged_df[col] = merged_df[col].apply(clean_text)

# Remove rows where body is fully empty — keep all lengths including 1 char
print("Removing empty bodies...")
before_empty = len(merged_df)
merged_df = merged_df[merged_df['body'] != '']
print(f"  Removed: {before_empty - len(merged_df):,} | Remaining: {len(merged_df):,}")

# Deduplicate by body
print("Removing duplicate bodies...")
before_dedup = len(merged_df)
merged_df = merged_df.drop_duplicates(subset=['body'], keep='first')
print(f"  Removed: {before_dedup - len(merged_df):,} | Remaining: {len(merged_df):,}")

# Normalize labels to binary 0/1
print("Normalizing labels...")
merged_df['label'] = pd.to_numeric(merged_df['label'], errors='coerce').fillna(0).astype(int)
merged_df['label'] = (merged_df['label'] >= 1).astype(int)

merged_df = merged_df.reset_index(drop=True)

print("\n" + "=" * 80)
print("DATASET STATISTICS")
print("=" * 80)

total = len(merged_df)
legit_count = (merged_df['label'] == 0).sum()
phish_count = (merged_df['label'] == 1).sum()

print(f"\nTotal: {total:,}")
print(f"Legitimate: {legit_count:,} ({legit_count/total*100:.2f}%)")
print(f"Phishing:   {phish_count:,} ({phish_count/total*100:.2f}%)")
if legit_count > 0:
    print(f"Imbalance ratio: 1:{phish_count/legit_count:.2f}")

print(f"\nComponent Coverage:")
for col in ['from', 'to', 'subject', 'body', 'reply_to', 'cc', 'bcc', 'date']:
    count = (merged_df[col] != '').sum()
    print(f"  {col}: {count:,} ({count/total*100:.1f}%)")

body_lengths = merged_df['body'].str.len()
print(f"\nBody Length Distribution:")
print(f"  Min:    {body_lengths.min()} char(s)")
print(f"  Max:    {body_lengths.max():,}")
print(f"  Mean:   {body_lengths.mean():.0f}")
print(f"  Median: {body_lengths.median():.0f}")
print(f"  Std:    {body_lengths.std():.0f}")

short_counts = {
    '1 char':      (body_lengths == 1).sum(),
    '2-5 chars':   ((body_lengths >= 2)  & (body_lengths <= 5)).sum(),
    '6-20 chars':  ((body_lengths >= 6)  & (body_lengths <= 20)).sum(),
    '21-100 chars':((body_lengths >= 21) & (body_lengths <= 100)).sum(),
    '100+ chars':  (body_lengths > 100).sum()
}

print(f"\nLength Breakdown:")
for label, count in short_counts.items():
    print(f"  {label}: {count:,} ({count/total*100:.2f}%)")

print(f"\nAvg subject length: {merged_df['subject'].str.len().mean():.0f} chars")
print(f"Avg from length:    {merged_df['from'].str.len().mean():.0f} chars")

# Stratified 80/10/10 train/test/val split
print("\n" + "=" * 80)
print("TRAIN / TEST / VALIDATION SPLIT (80/10/10)")
print("=" * 80)

train_df, temp_df = train_test_split(
    merged_df, test_size=0.2, random_state=42, stratify=merged_df['label']
)
test_df, val_df = train_test_split(
    temp_df, test_size=0.5, random_state=42, stratify=temp_df['label']
)

for name, split in [("Train", train_df), ("Test", test_df), ("Validation", val_df)]:
    print(f"\n{name}: {len(split):,} ({len(split)/total*100:.1f}%)")
    print(f"  Legitimate: {(split['label']==0).sum():,}")
    print(f"  Phishing:   {(split['label']==1).sum():,}")

# Save datasets
print("\n" + "=" * 80)
print("SAVING DATASETS")
print("=" * 80)

output_merged = os.path.join(PROCESSED_FOLDER, "merged_dataset.csv")
output_train  = os.path.join(PROCESSED_FOLDER, "train_dataset.csv")
output_test   = os.path.join(PROCESSED_FOLDER, "test_dataset.csv")
output_val    = os.path.join(PROCESSED_FOLDER, "validation_dataset.csv")

merged_df.to_csv(output_merged, index=False)
train_df.to_csv(output_train, index=False)
test_df.to_csv(output_test, index=False)
val_df.to_csv(output_val, index=False)
print("All datasets saved.")

# Save stats JSON
stats = {
    "timestamp": datetime.now().isoformat(),
    "total_emails": int(total),
    "legitimate_emails": int(legit_count),
    "phishing_emails": int(phish_count),
    "phishing_ratio": float(phish_count / total),
    "datasets_merged": 8,
    "preprocessing_notes": "All email lengths preserved including 1-char bodies",
    "sources": [
        "short.csv (100)",
        "CEAS_08.csv (39154)",
        "Enron.csv (29767)",
        "Ling.csv (2859)",
        "Nigerian_Fraud.csv (3332)",
        "legit.csv (108)",
        "phishing_legit_dataset_KD_10000.csv (10000)",
        "spam_dataset.csv (1000)"
    ],
    "components": {
        col: int((merged_df[col] != '').sum())
        for col in ['from', 'to', 'subject', 'body', 'reply_to', 'cc', 'bcc', 'date']
    },
    "email_length_distribution": {
        "1_char":          int(short_counts['1 char']),
        "2_to_5_chars":    int(short_counts['2-5 chars']),
        "6_to_20_chars":   int(short_counts['6-20 chars']),
        "21_to_100_chars": int(short_counts['21-100 chars']),
        "100_plus_chars":  int(short_counts['100+ chars']),
        "min_length":      int(body_lengths.min()),
        "max_length":      int(body_lengths.max()),
        "mean_length":     float(body_lengths.mean()),
        "median_length":   float(body_lengths.median()),
        "std_dev_length":  float(body_lengths.std())
    },
    "split": {
        name: {
            "total":      int(len(s)),
            "legitimate": int((s['label'] == 0).sum()),
            "phishing":   int((s['label'] == 1).sum())
        }
        for name, s in [("train", train_df), ("test", test_df), ("validation", val_df)]
    }
}

stats_path = os.path.join(PROCESSED_FOLDER, "dataset_stats.json")
with open(stats_path, 'w') as f:
    json.dump(stats, f, indent=2)
print(f"Stats saved: {stats_path}")

# Sample display
print("\n" + "=" * 80)
print("SAMPLE EMAILS")
print("=" * 80)

for label_name, label_val in [("LEGITIMATE", 0), ("PHISHING", 1)]:
    subset = merged_df[merged_df['label'] == label_val]
    samples = subset.sample(min(3, len(subset)), random_state=1)
    print(f"\n{label_name}:")
    for i, (_, row) in enumerate(samples.iterrows(), 1):
        body_preview = row['body'][:100] + ('...' if len(row['body']) > 100 else '')
        print(f"  {i}. From: {row['from'][:50] or '(empty)'}")
        print(f"     Subject: {row['subject'][:60] or '(empty)'}")
        print(f"     Body: {body_preview}")
        print(f"     Length: {len(row['body'])} chars")

# Show 5 shortest emails without adding column to merged_df
print("\nSHORTEST EMAILS:")
shortest = merged_df.loc[merged_df['body'].str.len().nsmallest(5).index]
for i, (_, row) in enumerate(shortest.iterrows(), 1):
    label_str = "LEGIT" if row['label'] == 0 else "PHISHING"
    print(f"  {i}. [{label_str}] '{row['body']}' ({len(row['body'])} chars)")

print("\n" + "=" * 80)
print("PREPROCESSING COMPLETE")
print("=" * 80)
print(f"\nOutput files:")
print(f"  {output_merged}")
print(f"  {output_train}")
print(f"  {output_test}")
print(f"  {output_val}")
print(f"  {stats_path}")
print("=" * 80)
