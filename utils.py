import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
import os

# Create output directory for visualizations
OUTPUT_DIR = "model_understanding/outputs"
if not os.path.exists(OUTPUT_DIR):
    os.makedirs(OUTPUT_DIR)

def save_figure(filename, fig=None):
    # Save matplotlib figure with timestamp
    if fig is None:
        fig = plt.gcf()
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = f"{OUTPUT_DIR}/{timestamp}_{filename}"
    fig.savefig(filepath, dpi=300, bbox_inches='tight')
    print(f"[SAVED] {filepath}")
    return filepath

def plot_feature_importance(features, importance_scores, title="Feature Importance"):
    # Plot feature importance bar chart
    plt.figure(figsize=(12, 6))
    
    sorted_idx = np.argsort(importance_scores)[::-1][:20]  # Top 20
    
    plt.barh(range(len(sorted_idx)), importance_scores[sorted_idx])
    plt.yticks(range(len(sorted_idx)), [features[i] for i in sorted_idx])
    plt.xlabel('Importance Score')
    plt.title(title)
    plt.tight_layout()
    
    return plt.gcf()

def plot_heatmap(data, title="Heatmap", cmap="RdYlGn"):
    # Plot heatmap
    plt.figure(figsize=(12, 8))
    sns.heatmap(data, cmap=cmap, annot=True, fmt='.2f')
    plt.title(title)
    plt.tight_layout()
    
    return plt.gcf()

def normalize_scores(scores):
    # Normalize scores to 0-1 range
    min_score = np.min(scores)
    max_score = np.max(scores)
    if max_score - min_score == 0:
        return np.zeros_like(scores)
    return (scores - min_score) / (max_score - min_score)

def get_top_words(text, n=20):
    # Extract top N words from text
    words = text.lower().split()
    return words[:n]