import os
import joblib
import numpy as np
import pandas as pd
from sklearn.mixture import GaussianMixture
from sklearn.preprocessing import StandardScaler

# Define the set of features we will use for training and inference
FEATURE_COLS = [
    'Destination Port',
    'Flow Duration',
    'Total Fwd Packets',
    'Total Backward Packets',
    'Total Length of Fwd Packets',
    'Total Length of Bwd Packets',
    'Flow Bytes/s',
    'Flow Packets/s',
    'Average Packet Size',
    'SYN Flag Count',
    'RST Flag Count',
    'PSH Flag Count',
    'ACK Flag Count'
]

class AnomalyDetector:
    """Gaussian mixture trained on normal flows only.

    A flow is anomalous when it is less likely than `contamination` of the
    normal flows held back from training.
    """

    def __init__(self, contamination=0.02, random_state=42, n_components=24, fit_rows=40000):
        self.contamination = contamination
        self.random_state = random_state
        self.fit_rows = fit_rows
        self.scaler = StandardScaler()
        self.model = GaussianMixture(
            n_components=n_components,
            reg_covar=1e-3,
            max_iter=60,
            random_state=random_state
        )
        self.threshold = None
        self.score_scale = None
        self.is_trained = False

    def clean_data(self, df):
        """Cleans and extracts selected features, handling NaNs and Infinities."""
        # Standardize column names (strip whitespace)
        df_clean = df.copy()
        df_clean.columns = [col.strip() for col in df_clean.columns]
        
        # Verify that all required features exist in the dataframe
        missing_cols = [col for col in FEATURE_COLS if col not in df_clean.columns]
        if missing_cols:
            raise ValueError(f"Missing required columns in input dataframe: {missing_cols}")
            
        # Select features
        df_features = df_clean[FEATURE_COLS].copy()
        
        # Replace inf and -inf with NaN, then fill NaNs with 0
        df_features.replace([np.inf, -np.inf], np.nan, inplace=True)
        df_features.fillna(0, inplace=True)
        
        # Clip negative values to 0 and log-transform to handle exponential scale skewness
        df_features = np.clip(df_features, 0, None)
        df_features = np.log1p(df_features)
        
        return df_features

    def train(self, df):
        """Fits the mixture on part of the baseline data and sets the threshold on the rest."""
        print("Cleaning training data...")
        X = self.clean_data(df).to_numpy()
        order = np.random.default_rng(self.random_state).permutation(len(X))
        n_fit = min(self.fit_rows, len(X) // 2)
        
        print("Scaling features...")
        X_fit = self.scaler.fit_transform(X[order[:n_fit]])
        X_held_out = self.scaler.transform(X[order[n_fit:]])
        
        print(f"Fitting Gaussian mixture on {n_fit} flows...")
        self.model.fit(X_fit)
        likelihood = self.model.score_samples(X_held_out)
        self.threshold = float(np.quantile(likelihood, self.contamination))
        self.score_scale = max(float(np.median(likelihood)) - self.threshold, 1e-6)
        self.is_trained = True
        print("Training complete.")

    def predict(self, df):
        """Scores and predicts anomaly status for input dataframe.
        
        Returns:
            predictions: numpy array of 1 (normal) or -1 (anomaly)
            scores: numpy array from -0.5 to 0.5 (negative means anomalous)
        """
        if not self.is_trained:
            raise ValueError("Model is not trained. Load a model or train first.")
            
        X_scaled = self.scaler.transform(self.clean_data(df).to_numpy())
        
        margin = self.model.score_samples(X_scaled) - self.threshold
        predictions = np.where(margin < 0, -1, 1)
        scores = 0.5 * np.tanh(margin / self.score_scale)
        
        return predictions, scores

    def save(self, directory):
        """Saves model and scaler to the specified directory."""
        os.makedirs(directory, exist_ok=True)
        joblib.dump(self.scaler, os.path.join(directory, 'scaler.joblib'))
        joblib.dump(self.model, os.path.join(directory, 'gaussian_mixture.joblib'))
        joblib.dump({'threshold': self.threshold, 'score_scale': self.score_scale}, os.path.join(directory, 'metadata.joblib'))
        print(f"Model saved successfully to {directory}")

    def load(self, directory):
        """Loads model and scaler from the specified directory."""
        scaler_path = os.path.join(directory, 'scaler.joblib')
        model_path = os.path.join(directory, 'gaussian_mixture.joblib')
        meta_path = os.path.join(directory, 'metadata.joblib')
        
        if not (os.path.exists(scaler_path) and os.path.exists(model_path) and os.path.exists(meta_path)):
            raise FileNotFoundError(f"Model files not found in {directory}. Run train.py first.")
            
        self.scaler = joblib.load(scaler_path)
        self.model = joblib.load(model_path)
        metadata = joblib.load(meta_path)
        self.threshold = metadata['threshold']
        self.score_scale = metadata['score_scale']
        self.is_trained = True
        print(f"Model loaded successfully from {directory}")
