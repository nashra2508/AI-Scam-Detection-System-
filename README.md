# 🛡️ AI Scam Detection System

An AI-powered application that helps users identify potentially fraudulent messages, suspicious links, and scam screenshots using Google Gemini and rule-based detection.

## 📌 About the Project

Online scams often use fake bank alerts, urgent messages, suspicious links, and requests for sensitive information such as OTPs and passwords.

The **AI Scam Detection System** analyzes text messages and uploaded screenshots to identify potential scam indicators and provide safety recommendations.

It combines AI-based analysis with rule-based checks to help users make more informed decisions before responding to suspicious content.

## ✨ Features

- **Text Analysis:** Analyze suspicious SMS messages, emails, and chat messages.
- **Screenshot Analysis:** Upload screenshots for AI-powered analysis.
- **AI Integration:** Uses Google Gemini for content analysis.
- **Rule-Based Detection:** Checks for common scam patterns, urgency, OTP requests, password requests, and suspicious URLs.
- **Risk Score:** Provides a risk score between 0 and 100.
- **Scam Classification:** Classifies results as Safe, Suspicious, or Scam.
- **Red Flag Detection:** Highlights suspicious phrases and explains why they may be dangerous.
- **Safety Recommendations:** Provides practical advice based on the analysis.
- **Language Selection:** Offers English, Hindi, and Marathi options in the interface.

## 🖥️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Streamlit | User interface |
| Google Gemini API | AI-powered content analysis |
| Google Gen AI SDK | Gemini integration |
| Python-dotenv | Environment variable management |
| Pytest | Automated testing |

## 🏗️ Project Structure

```text
AI-Scam-Detection-System/
│
├── app.py                  # Streamlit user interface
├── analyzer.py             # AI and rule-based detection engine
├── requirements.txt        # Project dependencies
├── .env                    # API key (not committed)
├── .env.example            # Environment variable template
├── .gitignore              # Git ignored files
│
└── tests/
    └── test_analyzer.py    # Automated tests
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/nashra2508/AI-Scam-Detection-System-.git
```

### 2. Open the project folder

```bash
cd AI-Scam-Detection-System-
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Activate the virtual environment

**Windows PowerShell:**

```powershell
.\.venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 6. Configure the Gemini API key

Create a file named `.env` in the project root directory.

Add your Gemini API key:

```env
GEMINI_API_KEY=your_gemini_api_key_here
```

Replace the placeholder with your own API key.

**Important:** Never upload your `.env` file or expose your API key on GitHub.

### 7. Run the application

```bash
python -m streamlit run app.py
```

The application will open in your browser.

## 🚀 How to Use

1. Open the Scam Detection System.
2. Select your preferred analysis language.
3. Paste a suspicious message or upload a screenshot.
4. Click **Analyze Now**.
5. Wait for the AI analysis.
6. Review the verdict and risk score.
7. Read the detected red flags and recommended safety actions.

## 📊 Detection Output

The application provides the following information:

| Output | Description |
|---|---|
| Verdict | Safe, Suspicious, or Scam |
| Risk Score | Score from 0 to 100 |
| Red Flags | Suspicious phrases and explanations |
| Safety Advice | Recommended precautions |
| Error | Error information, if analysis fails |

## 🧪 Running Tests

Run the automated analyzer tests using:

```bash
python -m pytest .\tests\test_analyzer.py -v
```

The test suite covers:

- OTP-related scam detection
- Password-related scam detection
- Urgent message detection
- Suspicious URL detection
- Risk score calculation
- Messages without detected red flags

## 🔐 Security and Privacy

- Keep API credentials in environment variables.
- Never commit `.env` to GitHub.
- Do not share OTPs, passwords, or banking credentials with anyone.
- Verify suspicious requests through official channels.

## ⚠️ Limitations

- AI-generated results are not guaranteed to be accurate.
- A message classified as safe may still be fraudulent.
- Rule-based detection primarily targets English-language patterns.
- New and sophisticated scam techniques may not always be detected.
- Internet connectivity and a valid Gemini API key are required for AI-powered analysis.

Always independently verify suspicious messages before taking action.

## 🔮 Future Improvements

- Support for additional Indian languages.
- Improved detection of phishing websites.
- More advanced image and screenshot analysis.
- Expanded scam-pattern database.
- Improved accuracy through additional testing and evaluation.
- Better reporting and analysis history.

## 👥 Team

**Project:** AI Scam Detection System

**Team Size:** 2 Members

Developed as a collaborative hackathon project.

## 📜 Disclaimer

This project is an educational and awareness tool. It does not guarantee the detection of every scam and should not replace independent verification or official cybersecurity guidance.

---

**Stay Alert. Think Before You Click. Stay Safe.** 🛡️