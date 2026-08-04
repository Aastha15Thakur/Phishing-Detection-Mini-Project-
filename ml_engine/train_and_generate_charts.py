import os
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, roc_curve, auc
)
import joblib

def run_pipeline():
    # 1. Load Dataset
    csv_path = os.path.join(os.path.dirname(__file__), "dataset", "phishing_10k.csv")
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset not found at {csv_path}. Run create_large_dataset.py first!")
        
    print(f"🔄 Loading dataset from {csv_path}...")
    df = pd.read_csv(csv_path)
    
    X = df.drop(columns=['label'])
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # 2. Train Model
    print("🌲 Training Random Forest Classifier on 10,000 samples...")
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    # 3. Evaluate Metrics
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]
    
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    
    print("\n📊 --- FINAL 10k MODEL PERFORMANCE ---")
    print(f"Accuracy : {acc * 100:.2f}%")
    print(f"Precision: {prec * 100:.2f}%")
    print(f"Recall   : {rec * 100:.2f}%")
    print(f"F1 Score : {f1 * 100:.2f}%")
    
    # 4. Save Trained Model
    model_path = os.path.join(os.path.dirname(__file__), "phishing_model.pkl")
    joblib.dump(model, model_path)
    print(f"\n✅ Model updated & saved to: {model_path}")
    
    # 5. Create Charts Directory
    charts_dir = os.path.join(os.path.dirname(__file__), "charts")
    os.makedirs(charts_dir, exist_ok=True)
    print(f"🎨 Generating presentation charts in: {charts_dir}")
    
    # ----------------------------------------------------
    # Chart 1: Confusion Matrix Heatmap
    # ----------------------------------------------------
    plt.figure(figsize=(6, 5))
    cm = confusion_matrix(y_test, y_pred)
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                xticklabels=['Legitimate', 'Phishing'], 
                yticklabels=['Legitimate', 'Phishing'])
    plt.title('Phishing Detection - Confusion Matrix', fontsize=14, fontweight='bold')
    plt.xlabel('Predicted Label', fontsize=12)
    plt.ylabel('True Label', fontsize=12)
    plt.tight_layout()
    cm_path = os.path.join(charts_dir, "confusion_matrix.png")
    plt.savefig(cm_path, dpi=300)
    plt.close()
    print(f"  Saved: {cm_path}")
    
    # ----------------------------------------------------
    # Chart 2: Feature Importance Bar Chart
    # ----------------------------------------------------
    plt.figure(figsize=(8, 5))
    importances = model.feature_importances_
    features = X.columns
    indices = np.argsort(importances)[::-1]
    
    sns.barplot(x=importances[indices], y=features[indices], palette='viridis')
    plt.title('ML Model Feature Importance Ranking', fontsize=14, fontweight='bold')
    plt.xlabel('Importance Score', fontsize=12)
    plt.ylabel('URL Security Feature', fontsize=12)
    plt.tight_layout()
    fi_path = os.path.join(charts_dir, "feature_importance.png")
    plt.savefig(fi_path, dpi=300)
    plt.close()
    print(f"  Saved: {fi_path}")
    
    # ----------------------------------------------------
    # Chart 3: ROC - AUC Curve
    # ----------------------------------------------------
    plt.figure(figsize=(6, 5))
    fpr, tpr, _ = roc_curve(y_test, y_proba)
    roc_auc = auc(fpr, tpr)
    
    plt.plot(fpr, tpr, color='darkorange', lw=2, label=f'ROC curve (AUC = {roc_auc:.4f})')
    plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('False Positive Rate', fontsize=12)
    plt.ylabel('True Positive Rate', fontsize=12)
    plt.title('Receiver Operating Characteristic (ROC) Curve', fontsize=14, fontweight='bold')
    plt.legend(loc="lower right", fontsize=11)
    plt.tight_layout()
    roc_path = os.path.join(charts_dir, "roc_curve.png")
    plt.savefig(roc_path, dpi=300)
    plt.close()
    print(f"  Saved: {roc_path}")
    
    print("\n🎉 ALL CHARTS GENERATED SUCCESSFULLY FOR PPT & REPORT!")

if __name__ == "__main__":
    run_pipeline()