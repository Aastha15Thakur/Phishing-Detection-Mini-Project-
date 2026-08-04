import os
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import joblib

def generate_sample_dataset():
    """Generates a realistic sample dataset of 1,000 URL feature samples."""
    np.random.seed(42)
    n_samples = 1000
    
    # 0 = Legitimate, 1 = Phishing/Scam
    labels = np.random.choice([0, 1], size=n_samples, p=[0.5, 0.5])
    
    # Features correlated with phishing (1) vs legitimate (0)
    url_length = np.where(labels == 1, np.random.randint(50, 150, n_samples), np.random.randint(15, 45, n_samples))
    has_ip = np.where(labels == 1, np.random.choice([0, 1], n_samples, p=[0.3, 0.7]), np.random.choice([0, 1], n_samples, p=[0.95, 0.05]))
    count_hyphens = np.where(labels == 1, np.random.randint(2, 8, n_samples), np.random.randint(0, 2, n_samples))
    count_dots = np.where(labels == 1, np.random.randint(3, 7, n_samples), np.random.randint(1, 3, n_samples))
    has_at_symbol = np.where(labels == 1, np.random.choice([0, 1], n_samples, p=[0.6, 0.4]), np.random.choice([0, 1], n_samples, p=[0.98, 0.02]))
    has_ssl = np.where(labels == 1, np.random.choice([0, 1], n_samples, p=[0.7, 0.3]), np.random.choice([0, 1], n_samples, p=[0.05, 0.95]))
    domain_age_days = np.where(labels == 1, np.random.randint(1, 60, n_samples), np.random.randint(365, 3650, n_samples))
    scam_keyword_count = np.where(labels == 1, np.random.randint(1, 5, n_samples), np.zeros(n_samples, dtype=int))

    df = pd.DataFrame({
        'url_length': url_length,
        'has_ip': has_ip,
        'count_hyphens': count_hyphens,
        'count_dots': count_dots,
        'has_at_symbol': has_at_symbol,
        'has_ssl': has_ssl,
        'domain_age_days': domain_age_days,
        'scam_keyword_count': scam_keyword_count,
        'label': labels
    })
    return df

def train_and_save_model():
    print("🔄 Generating dataset...")
    df = generate_sample_dataset()
    
    X = df.drop(columns=['label'])
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("🌲 Training Random Forest Classifier...")
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    y_pred = model.predict(X_test)
    
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    
    print("\n📊 --- MODEL EVALUATION METRICS ---")
    print(f"Accuracy : {acc * 100:.2f}%")
    print(f"Precision: {prec * 100:.2f}%")
    print(f"Recall   : {rec * 100:.2f}%")
    print(f"F1 Score : {f1 * 100:.2f}%")
    print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred))
    
    # Save model file
    model_path = os.path.join(os.path.dirname(__file__), "phishing_model.pkl")
    joblib.dump(model, model_path)
    print(f"\n✅ Model successfully saved to: {model_path}")

if __name__ == "__main__":
    train_and_save_model()