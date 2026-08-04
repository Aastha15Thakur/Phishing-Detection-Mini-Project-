import os
import joblib
import pandas as pd

# Load the trained model saved by train_model.py
MODEL_PATH = os.path.join(os.path.dirname(__file__), "phishing_model.pkl")

if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(f"Model file not found at {MODEL_PATH}. Run train_model.py first!")

model = joblib.load(MODEL_PATH)

def predict_risk(features_dict: dict) -> dict:
    """
    Takes a dictionary of extracted URL features and returns prediction & risk score.
    
    Expected features_dict keys:
    - url_length (int)
    - has_ip (int: 0 or 1)
    - count_hyphens (int)
    - count_dots (int)
    - has_at_symbol (int: 0 or 1)
    - has_ssl (int: 0 or 1)
    - domain_age_days (int)
    - scam_keyword_count (int)
    """
    # Expected feature order matching model training
    feature_columns = [
        'url_length', 'has_ip', 'count_hyphens', 'count_dots',
        'has_at_symbol', 'has_ssl', 'domain_age_days', 'scam_keyword_count'
    ]
    
    # Convert incoming dict into a single-row DataFrame
    input_df = pd.DataFrame([features_dict])[feature_columns]
    
    # Get probability of being Phishing (class 1)
    phishing_prob = model.predict_proba(input_df)[0][1]
    risk_score = round(float(phishing_prob * 100), 2)
    
    if risk_score >= 70:
        status = "High Risk Phishing"
    elif risk_score >= 40:
        status = "Suspicious"
    else:
        status = "Legitimate"
        
    return {
        "status": status,
        "risk_score": risk_score,
        "is_phishing": risk_score >= 50
    }

# Quick self-test if file is executed directly
if __name__ == "__main__":
    # Test 1: Fake Scam Site Features
    fake_site_features = {
        'url_length': 110,
        'has_ip': 1,
        'count_hyphens': 5,
        'count_dots': 4,
        'has_at_symbol': 1,
        'has_ssl': 0,
        'domain_age_days': 5,
        'scam_keyword_count': 3
    }
    
    result = predict_risk(fake_site_features)
    print("🧪 Test Run on Fake Site Features:")
    print("Result:", result)