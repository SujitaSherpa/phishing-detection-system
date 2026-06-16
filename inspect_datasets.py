
"""
Inspect ALL CSV datasets to understand their structure and content
"""

import pandas as pd
import os
import numpy as np

print("=" * 100)
print("COMPREHENSIVE DATASET INSPECTION")
print("=" * 100)

RAW_FOLDER = "data/raw"

# Get all CSV files
csv_files = [f for f in os.listdir(RAW_FOLDER) if f.endswith('.csv')]
csv_files.sort()

print(f"\nFound {len(csv_files)} CSV files:\n")

datasets_info = {}

for idx, csv_file in enumerate(csv_files, 1):
    file_path = os.path.join(RAW_FOLDER, csv_file)
    
    print("=" * 100)
    print(f"{idx}. {csv_file}")
    print("=" * 100)
    
    try:
        # Read file
        df = pd.read_csv(file_path)
        
        print(f"\nShape: {len(df):,} rows × {len(df.columns)} columns")
        print(f"\nColumns: {df.columns.tolist()}")
        
        # Data types
        print(f"\nData Types:")
        for col in df.columns:
            print(f"  {col}: {df[col].dtype}")
        
        # Missing values
        print(f"\nMissing Values:")
        missing = df.isnull().sum()
        for col in df.columns:
            if missing[col] > 0:
                print(f"  {col}: {missing[col]:,} ({missing[col]/len(df)*100:.2f}%)")
        
        # Sample data
        print(f"\nFirst Row:")
        for col in df.columns:
            val = str(df[col].iloc[0])[:100]
            print(f"  {col}: {val}")
        
        # Look for label/class column
        label_cols = [col for col in df.columns if col.lower() in ['label', 'class', 'spam', 'phishing', 'target', 'y']]
        
        if label_cols:
            label_col = label_cols[0]
            print(f"\nLabel Column: {label_col}")
            print(f"Value Counts:")
            print(df[label_col].value_counts())
        else:
            print(f"\nNo label column detected")
        
        # Look for email text columns
        text_cols = [col for col in df.columns if col.lower() in ['body', 'text', 'content', 'message', 'email', 'subject', 'from', 'to']]
        print(f"\nText/Email Columns Found: {text_cols}")
        
        # Store info
        datasets_info[csv_file] = {
            'rows': len(df),
            'cols': len(df.columns),
            'columns': df.columns.tolist(),
            'label_col': label_cols[0] if label_cols else None,
            'text_cols': text_cols
        }
        
        print()
        
    except Exception as e:
        print(f"ERROR: {e}\n")

# Summary
print("\n" + "=" * 100)
print("SUMMARY")
print("=" * 100)

total_rows = sum(info['rows'] for info in datasets_info.values())
total_cols = sum(info['cols'] for info in datasets_info.values())

print(f"\nTotal datasets: {len(datasets_info)}")
print(f"Total rows (combined): {total_rows:,}")
print(f"Total columns (combined): {total_cols:,}")

print(f"\nDataset Overview:")
print(f"{'Dataset':<40} {'Rows':>12} {'Columns':>10} {'Label Col':<15} {'Email Cols':<30}")
print("-" * 100)

for name, info in datasets_info.items():
    label = info['label_col'] if info['label_col'] else 'NONE'
    text = ', '.join(info['text_cols'][:2]) if info['text_cols'] else 'NONE'
    print(f"{name:<40} {info['rows']:>12,} {info['cols']:>10} {label:<15} {text:<30}")

print("\n" + "=" * 100)
print("RECOMMENDATIONS FOR PREPROCESSING")
print("=" * 100)

print("\nTo properly merge these datasets, we need to:")
print("1. Standardize column names (from, to, subject, body, label)")
print("2. Extract email components from each dataset")
print("3. Normalize labels (ensure 0 = legitimate, 1 = phishing/spam)")
print("4. Handle missing values appropriately")
print("5. Merge all into single dataset with consistent schema")
print("\nSee output above for specific structure of each dataset")

print("\n" + "=" * 100)
