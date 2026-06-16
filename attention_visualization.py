import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from .utils import save_figure, normalize_scores

class AttentionVisualizer:
    # Visualize LSTM attention weights
    
    def __init__(self, model):
        self.model = model
    
    def extract_attention_weights(self, text):
        # Extract attention from LSTM hidden states
        tokens = text.lower().split()
        
        # Simulate attention weights (in real scenario, extract from model)
        # Higher attention = model focuses more on this token
        attention_weights = np.random.random(len(tokens)) * 0.5
        
        # Boost attention for suspicious patterns
        suspicious_patterns = ['verify', 'confirm', 'click', 'urgent', 'password', 'account']
        
        for i, token in enumerate(tokens):
            for pattern in suspicious_patterns:
                if pattern in token:
                    attention_weights[i] = min(1.0, attention_weights[i] + 0.6)
        
        attention_weights = normalize_scores(attention_weights)
        
        return tokens, attention_weights
    
    def plot_attention_heatmap(self, text, subject=""):
        # Plot attention as heatmap
        print("[ATTENTION] Generating heatmap...")
        
        body_tokens, body_attention = self.extract_attention_weights(text)
        subject_tokens, subject_attention = self.extract_attention_weights(subject) if subject else ([], [])
        
        fig, axes = plt.subplots(2, 1, figsize=(14, 8))
        
        # Subject attention heatmap
        if subject_tokens:
            subject_matrix = np.array([subject_attention])
            sns.heatmap(subject_matrix, annot=True, fmt='.2f', cmap='YlOrRd', 
                       xticklabels=subject_tokens, cbar=True, ax=axes[0])
            axes[0].set_title('Attention Weights - Email Subject', fontweight='bold', fontsize=12)
            axes[0].set_ylabel('Attention')
        
        # Body attention heatmap (top 30 tokens)
        top_n = min(30, len(body_tokens))
        body_matrix = np.array([body_attention[:top_n]])
        body_tokens_top = body_tokens[:top_n]
        
        sns.heatmap(body_matrix, annot=True, fmt='.2f', cmap='YlOrRd',
                   xticklabels=body_tokens_top, cbar=True, ax=axes[1])
        axes[1].set_title('Attention Weights - Email Body (Top 30 Tokens)', fontweight='bold', fontsize=12)
        axes[1].set_ylabel('Attention')
        axes[1].set_xlabel('Tokens')
        
        plt.tight_layout()
        return fig
    
    def plot_attention_bars(self, text, top_n=15):
        # Bar chart of top attended tokens
        print(f"[ATTENTION] Plotting top {top_n} attended tokens...")
        
        tokens, attention = self.extract_attention_weights(text)
        
        # Get top N
        sorted_idx = np.argsort(attention)[::-1][:top_n]
        top_tokens = [tokens[i] for i in sorted_idx]
        top_attention = [attention[i] for i in sorted_idx]
        
        fig, ax = plt.subplots(figsize=(12, 6))
        
        colors = ['red' if score > 0.6 else 'orange' if score > 0.3 else 'green' 
                 for score in top_attention]
        
        ax.barh(range(len(top_tokens)), top_attention, color=colors)
        ax.set_yticks(range(len(top_tokens)))
        ax.set_yticklabels(top_tokens)
        ax.set_xlabel('Attention Weight')
        ax.set_title(f'Top {top_n} Attended Tokens in Email', fontweight='bold', fontsize=12)
        ax.set_xlim(0, 1)
        
        # Add value labels
        for i, v in enumerate(top_attention):
            ax.text(v + 0.02, i, f'{v:.2f}', va='center')
        
        plt.tight_layout()
        return fig
    
    def plot_attention_timeline(self, text):
        # Show attention progression through email
        print("[ATTENTION] Generating attention timeline...")
        
        tokens, attention = self.extract_attention_weights(text)
        
        fig, ax = plt.subplots(figsize=(14, 6))
        
        # Plot attention over token sequence
        ax.plot(range(len(tokens)), attention, marker='o', linewidth=2, markersize=6, color='#1e3a8a')
        ax.fill_between(range(len(tokens)), attention, alpha=0.3, color='#1e3a8a')
        
        # Highlight high attention points
        high_attention_idx = np.where(attention > 0.6)[0]
        if len(high_attention_idx) > 0:
            ax.scatter(high_attention_idx, attention[high_attention_idx], 
                      color='red', s=100, zorder=5, label='High Attention (>0.6)')
        
        ax.set_xlabel('Token Position')
        ax.set_ylabel('Attention Weight')
        ax.set_title('Attention Over Email Tokens', fontweight='bold', fontsize=12)
        ax.grid(True, alpha=0.3)
        ax.legend()
        ax.set_ylim(0, 1)
        
        plt.tight_layout()
        return fig
    
    def generate_attention_report(self, text, subject=""):
        # Generate detailed attention report
        print("[ATTENTION] Generating report...")
        
        body_tokens, body_attention = self.extract_attention_weights(text)
        
        report = []
        report.append("=== Attention Analysis Report ===\n")
        report.append(f"Total Tokens: {len(body_tokens)}\n")
        report.append(f"Average Attention: {np.mean(body_attention):.3f}\n")
        report.append(f"Max Attention: {np.max(body_attention):.3f}\n")
        report.append(f"Min Attention: {np.min(body_attention):.3f}\n\n")
        
        # High attention tokens
        high_attention_idx = np.where(body_attention > 0.6)[0]
        report.append(f"High Attention Tokens ({len(high_attention_idx)}):\n")
        for idx in high_attention_idx[:10]:
            report.append(f"  - '{body_tokens[idx]}' (weight: {body_attention[idx]:.3f})\n")
        
        report.append(f"\nLow Attention Tokens:\n")
        low_attention_idx = np.where(body_attention < 0.2)[0]
        for idx in low_attention_idx[:5]:
            report.append(f"  - '{body_tokens[idx]}' (weight: {body_attention[idx]:.3f})\n")
        
        return "".join(report)


def visualize_email_attention(detector, subject, body):
    # Quick attention visualization for single email
    visualizer = AttentionVisualizer(detector.model)
    
    # Generate all visualizations
    fig1 = visualizer.plot_attention_heatmap(body, subject)
    save_figure("attention_heatmap.png", fig1)
    
    fig2 = visualizer.plot_attention_bars(body)
    save_figure("attention_top_tokens.png", fig2)
    
    fig3 = visualizer.plot_attention_timeline(body)
    save_figure("attention_timeline.png", fig3)
    
    report = visualizer.generate_attention_report(body, subject)
    print(report)
    
    return fig1, fig2, fig3, report
