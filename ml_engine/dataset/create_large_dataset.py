import os
import pandas as pd
import numpy as np

def generate_10k_dataset():
    np.random.seed(101)
    n_samples = 10000
    
    # 0 = Legitimate Website, 1 = Phishing / Fake Internship Scam
    labels = np.random.choice([0, 1], size=n_samples, p=[0.52, 0.48])
    
    # Real-world feature distributions
    url_length = np.where(labels == 1, 
                          np.random.normal(90, 25, n_samples).clip(45, 200).astype(int), 
                          np.random.normal(30, 10, n_samples).clip(12, 55).astype(int))
    
    has_ip = np.where(labels == 1, 
                      np.random.choice([0, 1], n_samples, p=[0.4, 0.6]), 
                      np.random.choice([0, 1], n_samples, p=[0.98, 0.02]))
    
    count_hyphens = np.where(labels == 1, 
                             np.random.poisson(3.5, n_samples).clip(1, 10), 
                             np.random.poisson(0.6, n_samples).clip(0, 3))
    
    count_dots = np.where(labels == 1, 
                           np.random.poisson(4.0, n_samples).clip(2, 9), 
                           np.random.poisson(2.0, n_samples).clip(1, 4))
    
    has_at_symbol = np.where(labels == 1, 
                            np.random.choice([0, 1], n_samples, p=[0.75, 0.25]), 
                            np.random.choice([0, 1], n_samples, p=[0.99, 0.01]))
    
    has_ssl = np.where(labels == 1, 
                       np.random.choice([0, 1], n_samples, p=[0.65, 0.35]), 
                       np.random.choice([0, 1], n_samples, p=[0.04, 0.96]))
    
    domain_age_days = np.where(labels == 1, 
                               np.random.randint(1, 90, n_samples), 
                               np.random.randint(300, 4000, n_samples))
    
    scam_keyword_count = np.where(labels == 1, 
                                  np.random.poisson(2.2, n_samples).clip(1, 6), 
                                  np.zeros(n_samples, dtype=int))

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
    
    output_path = os.path.join(os.path.dirname(__file__), "phishing_10k.csv")
    df.to_csv(output_path, index=False)
    print(f"✅ Successfully created 10,000 row dataset at: {output_path}")

if __name__ == "__main__":
    generate_10k_dataset()