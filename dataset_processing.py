import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
import os
import joblib

def preprocess_unsw_nb15(train_path='dataset/UNSW_NB15_training-set.csv', test_path='dataset/UNSW_NB15_testing-set.csv'):
    """
    Comprehensive preprocessing for the UNSW-NB15 dataset.
    Includes: Handling missing values, Encoding, and Normalization.
    """
    print(f"Loading datasets from {train_path} and {test_path}...")
    
    if not os.path.exists(train_path) or not os.path.exists(test_path):
        raise FileNotFoundError("UNSW-NB15 CSV files not found in dataset/ folder.")

    train_df = pd.read_csv(train_path)
    test_df = pd.read_csv(test_path)
    
    # Combine for consistent encoding
    df = pd.concat([train_df, test_df], axis=0)
    
    # 1. Drop unnecessary columns
    drop_cols = ['id', 'label'] # 'label' is binary, 'attack_cat' is multi-class
    for col in drop_cols:
        if col in df.columns:
            df.drop(col, axis=1, inplace=True)
            
    # 2. Handle missing values
    df.replace('-', np.nan, inplace=True)
    # Fill numeric with median, categorical with mode
    for col in df.columns:
        if df[col].dtype == 'object':
            df[col].fillna(df[col].mode()[0], inplace=True)
        else:
            df[col].fillna(df[col].median(), inplace=True)
            
    # 3. Encoding Categorical Features
    label_encoders = {}
    cat_cols = ['proto', 'service', 'state']
    for col in cat_cols:
        if col in df.columns:
            le = LabelEncoder()
            df[col] = le.fit_transform(df[col].astype(str))
            label_encoders[col] = le
            
    # 4. Target Encoding
    target_encoding = LabelEncoder()
    target = target_encoding.fit_transform(df['attack_cat'])
    df.drop('attack_cat', axis=1, inplace=True)
    
    # 5. Feature Normalization
    scaler = StandardScaler()
    features = df.columns.tolist()
    df_scaled = scaler.fit_transform(df)
    
    # 6. Split back
    X_train = df_scaled[:len(train_df)]
    X_test = df_scaled[len(train_df):]
    y_train = target[:len(train_df)]
    y_test = target[len(train_df):]
    
    print("Preprocessing complete.")
    return X_train, X_test, y_train, y_test, scaler, target_encoding, label_encoders, features

if __name__ == "__main__":
    # Test
    try:
        preprocess_unsw_nb15()
    except Exception as e:
        print(e)
