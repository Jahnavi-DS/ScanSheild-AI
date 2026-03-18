# ScamShield AI

ScamShield AI is an **AI-powered threat detection** web app that helps users in India quickly check if messages, screenshots, PDFs, or APK files might be part of a scam. [page:1]

## Features

- AI scan for SMS, WhatsApp messages, and other text-based scams. [page:1]  
- Screenshot upload to analyze visual scam content like fake bank alerts or lottery messages. [page:1]  
- File Scanner mode for **PDF** and **APK** files:
  - PDF analysis for phishing links, fake branding, and fraud language. [page:1]  
  - APK analysis via filename and context (e.g., “WhatsApp Gold”, “Free Netflix Mod”) to flag suspicious apps from unofficial sources. [page:1]  
- Clear **SAFE / UNSAFE** verdict with suggested next actions. [page:1]  
- Bright, high-contrast, blue-themed UI optimized for readability. [page:1]  
- Example scams (OTP scam, fake lottery, job fraud, phishing links, and legitimate OTP) to quickly test the app. [page:1]  

## Tech Stack

- React with TypeScript (`src/App.tsx`) [page:1]  
- CSS styling (`src/index.css`) [page:1]  
- Google AI Studio / Gemini 3 Flash for analysis logic (prompting and reasoning). [page:1]  

## Core UX Flow

1. Choose **Message Scan** or **File Scanner (APK/PDF)** from the mode toggle. [page:1]  
2. For Message Scan:
   - Paste suspicious text (SMS / WhatsApp) into the input, or  
   - Upload a screenshot. [page:1]  
3. For File Scanner:
   - Upload a PDF or APK file. [page:1]  
4. Run the **Threat Scan** to let the AI analyze the input and display a verdict plus safety guidance. [page:1]  

## Example Use Cases

- “Your SBI account will be blocked. Verify: sbi-kyc.in/verify” (KYC phishing). [page:1]  
- Fake lottery wins claiming ₹25 lakh KBC prize. [page:1]  
- Work-from-home job scams asking for upfront registration fees. [page:1]  
- Fake Amazon order cancellation links. [page:1]  
- Legitimate OTP messages from banks as control samples. [page:1]  

## Getting Started

```bash
# Install dependencies
npm install

# Run development server
npm run dev

# Or, for a typical CRA/Vite build
npm run build
npm run preview
```

Adjust commands based on your chosen React tooling (Vite, CRA, etc.).

## Project Structure

```text
src/
  App.tsx       # Main ScamShield AI UI and logic
  index.css     # Global styling, bright blue theme, layout
  main.tsx / index.tsx  # React entry point (depends on setup)
public/
  # Optional example images or icons
```

## How It Works (High-Level)

- For text and screenshots, the app sends the content to a Gemini-powered agent that looks for:
  - Urgent / threatening language  
  - Requests for OTPs, passwords, or payments  
  - Suspicious links or phone numbers  
  - Known scam patterns common in India. [page:1]  
- For PDFs, it analyzes embedded text and links. [page:1]  
- For APKs, it performs metadata and contextual analysis based on filename, size, and user context (not full static/dynamic analysis). [page:1]  

## Disclaimer

ScamShield AI is a helper tool and does not guarantee 100% detection of scams or malware. [page:1]  
Always double-check with your bank, employer, or official channels before sharing sensitive information.

## License

Add your preferred license here (e.g., MIT).
