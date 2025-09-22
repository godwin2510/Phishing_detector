import pandas as pd
import regex as re
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
from urllib.parse import urlparse

# --- 1. Feature Extraction Functions ---
# (No changes in this section)
def has_ip_address(url):
    """Checks if the URL contains an IP address."""
    match = re.search(
        r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.'
        r'([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\/)|'
        r'((0x[0-9a-fA-F]{1,2})\.(0x[0-9a-fA-F]{1,2})\.(0x[0-9a-fA-F]{1,2})\.(0x[0-9a-fA-F]{1,2})\/)'
        r'(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}', url)
    return 1 if match else 0

def url_length(url):
    """Returns 1 if the URL length is suspicious, otherwise 0."""
    return 1 if len(url) >= 54 else 0

def count_dots(url):
    """Counts the number of dots in the URL."""
    return url.count('.')

def has_at_symbol(url):
    """Checks for the '@' symbol in the URL."""
    return 1 if '@' in url else 0

def has_double_slash(url):
    """Checks for '//' redirection."""
    return 1 if url.rfind('//') > 7 else 0

def count_subdomains(url):
    """Counts the number of subdomains."""
    try:
        subdomain = urlparse(url).hostname.replace('www.', '').split('.')
        return len(subdomain) - 2
    except:
        return 0

def has_sensitive_words(url):
    """Checks for common phishing keywords in the URL."""
    sensitive_words = ['secure', 'login', 'verify', 'account', 'password', 'update', 'banking']
    return 1 if any(word in url.lower() for word in sensitive_words) else 0
    
def uses_shortening_service(url):
    """Checks if the domain is a known URL shortening service."""
    shorteners = ['bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'is.gd', 'cli.gs', 'tr.im']
    try:
        domain = urlparse(url).hostname
        return 1 if domain in shorteners else 0
    except:
        return 0

def digit_letter_ratio(url):
    """Calculates the ratio of digits to letters in the URL."""
    try:
        digits = sum(c.isdigit() for c in url)
        letters = sum(c.isalpha() for c in url)
        return digits / (letters + 1)
    except:
        return 0

# --- 2. Data Preparation ---
# NOTE: Using 57000 rows as per your last test
df = pd.read_csv('data/phishing_site_urls.csv', nrows=57000)

url_column = 'URL'
label_column = 'Label'

# --- 3. Extract Features for the Dataset ---
df['has_ip'] = df[url_column].apply(has_ip_address)
df['long_url'] = df[url_column].apply(url_length)
df['dot_count'] = df[url_column].apply(count_dots)
df['has_at'] = df[url_column].apply(has_at_symbol)
df['has_redirect'] = df[url_column].apply(has_double_slash)
df['subdomain_count'] = df[url_column].apply(count_subdomains)
df['has_sensitive'] = df[url_column].apply(has_sensitive_words)
df['is_shortened'] = df[url_column].apply(uses_shortening_service)
df['digit_ratio'] = df[url_column].apply(digit_letter_ratio)

# --- 4. Model Training & Hyperparameter Tuning ---
features = [
    'has_ip', 'long_url', 'dot_count', 'has_at', 'has_redirect',
    'subdomain_count', 'has_sensitive', 'is_shortened', 'digit_ratio'
]
X = df[features]
y = df[label_column]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)

# --- NEW: Hyperparameter Tuning with GridSearchCV ---

# Define the settings (parameter grid) to test
param_grid = {
    'n_estimators': [100, 200],      # Number of trees
    'max_depth': [10, 20, None],     # Maximum depth of the trees
    'min_samples_split': [2, 5]      # Minimum samples required to split a node
}

# Create a GridSearchCV object. cv=3 means 3-fold cross-validation.
# n_jobs=-1 uses all available CPU cores to speed up the process.
grid_search = GridSearchCV(estimator=RandomForestClassifier(random_state=42),
                           param_grid=param_grid,
                           cv=3,
                           n_jobs=-1,
                           verbose=2) # Verbose=2 shows progress

print("Starting hyperparameter tuning...")
grid_search.fit(X_train, y_train)

# Get the best model found by the grid search
best_model = grid_search.best_estimator_

print("\nBest parameters found:")
print(grid_search.best_params_)
print("-" * 30)


# --- 5. Model Evaluation ---
# Evaluate the BEST model on the test set
y_pred = best_model.predict(X_test)
acc = accuracy_score(y_test, y_pred)
print(f"Tuned Model Accuracy: {acc * 100:.2f}%")
print("-" * 30)


# --- 6. Prediction on a New URL --- 🛡️
def predict_url(url, model):
    """Extracts features from a new URL and predicts if it's phishing using the provided model."""
    url_features = {
        'has_ip': [has_ip_address(url)],
        'long_url': [url_length(url)],
        'dot_count': [count_dots(url)],
        'has_at': [has_at_symbol(url)],
        'has_redirect': [has_double_slash(url)],
        'subdomain_count': [count_subdomains(url)],
        'has_sensitive': [has_sensitive_words(url)],
        'is_shortened': [uses_shortening_service(url)],
        'digit_ratio': [digit_letter_ratio(url)]
    }
    
    features_df = pd.DataFrame.from_dict(url_features)
    features_df = features_df[features]
    
    prediction = model.predict(features_df)
    
    if prediction[0] == 1 or prediction[0] == 'bad':
        print(f"The URL '{url}' is likely PHISHING! 🎣")
    else:
        print(f"The URL '{url}' seems LEGITIMATE. ✅")

# Test with new URLs using the best model
predict_url("https://www.myuniversity.edu/portal", best_model)
predict_url("http://bankofamerica.com.security-alert.net/login.html", best_model)
predict_url("https://t.co/scamlink123", best_model)

