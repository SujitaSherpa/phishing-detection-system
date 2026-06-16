# Phishing Detection using ML

This is my final-year project for detecting phishing emails using a **Bidirectional LSTM** model.  
The project can (1) preprocess the dataset, (2) train and save the model, (3) run predictions, and (4) open a simple Streamlit app.

---

## What’s inside

### Main scripts
- `src/preprocess.py`  
  Cleans/prepares the dataset and generates the feature file used for training.
- `src/train_model.py`  
  Trains the LSTM model and saves the trained model + tokenizer + metadata.
- `src/predict.py`  
  Loads the saved model/tokenizer and predicts whether an email is phishing or legit (and scans URLs found in the text).
- `streamlit_app.py`  
  Runs the Streamlit UI.

### Folders
- `data/`
  - `data/raw/` → raw dataset files
  - `data/preprocessed/` → generated files (example: `features.csv`)
- `models/` → saved model files after training:
  - `lstm_model.keras`
  - `tokenizer.pkl`
  - `model_metadata.json`
- `venv312/` → virtual environment (do not upload to GitHub)

---

## Requirements
- Windows
- Python **3.12**
- PowerShell (recommended)

> I’m using Python 3.12 because TensorFlow was not working properly for this project on Python 3.13.

---

## Setup (first time)

### 1) Create a virtual environment
From the project folder:

```powershell
py -3.12 -m venv venv312