Phishing URL Detection with Machine Learning
This project is a Python-based phishing detection system that uses machine learning to classify URLs as either "Legitimate" or "Phishing". It works by extracting various features from a given URL and feeding them into a trained Random Forest Classifier to make a prediction.

Features
The model analyzes URLs based on a variety of lexical features to identify suspicious patterns. The key features extracted are:

URL Length: Checks for excessively long URLs.

IP Address Presence: Detects if an IP address is used in the domain name.

Special Characters: Looks for symbols like @ or multiple // slashes.

Domain/Subdomain Analysis: Counts the number of dots and subdomains.

Presence of Sensitive Words: Scans for keywords often used in phishing (e.g., "login", "secure", "bank").

Use of Shortening Services: Identifies URLs created by services like bit.ly.

Digit-to-Letter Ratio: Calculates the ratio of numbers to letters in the URL.

How to Run This Project
To get this project running on your local machine, follow these simple steps.

Prerequisites
You need to have Python 3 installed on your system.

1. Clone the Repository
First, clone this repository to your local machine (or simply download the files as a ZIP).

git clone [https://github.com/your-username/your-repository-name.git](https://github.com/your-username/your-repository-name.git)
cd your-repository-name

2. Install Dependencies
This project requires a few Python libraries. You can install them using pip:

pip install pandas scikit-learn regex

3. Place Your Dataset
Make sure your dataset is located in the data/ folder and is named phishing_site_urls.csv. The script expects this file path to load the training data.

4. Run the Script
Execute the main script from the terminal to train the model and see the predictions:

python detector.py

The script will output the model's accuracy and then test its prediction on a few sample URLs.

Technology Stack
Python: The core programming language used.

Pandas: For data manipulation and loading the dataset.

Scikit-learn: For building and evaluating the Random Forest machine learning model.

Regex: Used for pattern matching in the feature extraction functions.
