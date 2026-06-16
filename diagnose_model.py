# diagnose_model.py  # Script file name
import sys  # Import sys so we can edit Python's module search path
sys.path.append('.')  # Allow importing local files (like predict.py) from the current folder

from src.predict import PhishingDetector  # Import your phishing detector class
import numpy as np  # Import numpy for min/max/mean/std calculations

detector = PhishingDetector()  # Create the detector object (loads model + tokenizers + thresholds)

# Test emails  # A list of sample emails to test the model on
test_cases = [  # Start test case list
    {  # Test case 1 dictionary
        'name': 'Clear Phishing',  # Label for this test case
        'subject': 'URGENT: Verify your account immediately',  # Email subject text
        'body': 'Click here to verify your account. Your password will expire in 24 hours.',  # Email body text
        'from': 'noreply@security-alert.fake.com',  # Sender email address
    },  # End test case 1
    {  # Test case 2 dictionary
        'name': 'Clear Legitimate',  # Label for this test case
        'subject': 'Meeting tomorrow at 2 PM',  # Email subject text
        'body': 'Hi, just confirming our meeting tomorrow at 2 PM in conference room B.',  # Email body text
        'from': 'colleague@company.com',  # Sender email address
    },  # End test case 2
    {  # Test case 3 dictionary
        'name': 'Ambiguous Email 1',  # Label for this test case
        'subject': 'Your account status',  # Email subject text
        'body': 'Please review your account information.',  # Email body text
        'from': 'support@company.com',  # Sender email address
    },  # End test case 3
    {  # Test case 4 dictionary
        'name': 'Ambiguous Email 2',  # Label for this test case
        'subject': 'Action required',  # Email subject text
        'body': 'We need you to confirm your details in the system.',  # Email body text
        'from': 'admin@service.com',  # Sender email address
    },  # End test case 4
]  # End test case list

print("=" * 100)  # Print a separator line for readability
print("MODEL DIAGNOSIS - PROBABILITY DISTRIBUTION")  # Print header title
print("=" * 100)  # Print another separator line

probabilities = []  # Store raw model probabilities from each test

for test in test_cases:  # Loop through each test email
    result = detector.predict(  # Run the phishing detector prediction
        subject=test['subject'],  # Use this test's subject
        from_addr=test['from'],  # Use this test's sender
        to_addr='user@gmail.com',  # Fixed recipient for testing
        reply_to='',  # Empty reply-to for testing
        body=test['body'],  # Use this test's body
        date=''  # Empty date for testing
    )  # End predict call
    
    prob = result['model_probability']  # Extract the raw ML model probability
    probabilities.append(prob)  # Save it to the list for later stats
    
    print(f"\n{test['name']}:")  # Print which test case is being shown
    print(f"  Raw Model Probability: {prob:.6f}")  # Print raw model output probability
    print(f"  Adjusted Probability: {result['probability']:.6f}")  # Print post-fusion adjusted probability
    print(f"  Confidence: {result['confidence']:.6f}")  # Print computed confidence score
    print(f"  Recommendation: {result['recommendation']}")  # Print final decision label (ALLOW/REVIEW/BLOCK)
    print(f"  Is Phishing: {result['is_phishing']}")  # Print boolean phishing flag

print("\n" + "=" * 100)  # Print separator before statistics section
print("PROBABILITY STATISTICS")  # Print statistics header
print("=" * 100)  # Print separator line
print(f"Min: {np.min(probabilities):.6f}")  # Print minimum probability seen
print(f"Max: {np.max(probabilities):.6f}")  # Print maximum probability seen
print(f"Mean: {np.mean(probabilities):.6f}")  # Print average probability
print(f"Std: {np.std(probabilities):.6f}")  # Print standard deviation of probabilities
print(f"\nUnique values: {sorted(set(probabilities))}")  # Print distinct raw probability values

# Check if all probabilities are 0.0 or 1.0  # Detect if the model is outputting only binary extremes
binary_probs = [p for p in probabilities if p in [0.0, 1.0]]  # Keep only probs that are exactly 0.0 or 1.0
print(f"\nBinary predictions (0.0 or 1.0): {len(binary_probs)}/{len(probabilities)}")  # Print how many are binary

if len(binary_probs) == len(probabilities):  # If every probability was exactly 0 or 1
    print("\n  WARNING: Model is giving ONLY binary predictions (0.0 or 1.0)")  # Print warning message
    print("This suggests overfitting or the model is too confident.")  # Explain why it could be bad
    print("\nPossible causes:")  # Start possible causes list
    print("1. Training data was very similar to test data")  # Cause 1
    print("2. Model architecture might be too complex")  # Cause 2
    print("3. Tokenizers might be limiting vocabulary")  # Cause 3
else:  # Otherwise, probabilities are not all binary
    print("\n✓ Model is giving varied probability scores")  # Print success message that probabilities vary
