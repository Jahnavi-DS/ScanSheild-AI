/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useRef, useEffect } from 'react';
import { GoogleGenAI } from "@google/genai";
import { motion, AnimatePresence } from "motion/react";
import { Shield, Camera, X, RotateCw, AlertTriangle, CheckCircle2, AlertOctagon, ChevronRight, Info, Globe, ExternalLink, History, Trash2, FileText, FileCode, FileWarning } from "lucide-react";

// Initialize Gemini
const genAI = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY || "" });

interface ScanResult {
  verdict: 'SAFE' | 'UNSAFE';
  threatLevel: 'SCAM' | 'SUSPICIOUS' | 'CLEAN';
  confidence: number;
  scam_type: string | null;
  analysis: string;
  risk_indicators: string[];
  actions: string[];
  web_intelligence?: {
    source_verification: string;
    reported_incidents: string;
    official_links: string[];
  };
}

interface HistoryItem {
  id: string;
  timestamp: number;
  input: string;
  hasFile: boolean;
  result: ScanResult;
}

const EXAMPLES = [
  { tag: "OTP Scam", text: "SBI: Your account will be blocked. Share OTP 847291 to unblock immediately." },
  { tag: "Fake Lottery", text: "Congratulations! You won ₹25 lakh KBC prize. Call 9876543210 to claim." },
  { tag: "Job Fraud", text: "WFH ₹5000/day, pay ₹500 registration fee to start. WhatsApp 8765432109." },
  { tag: "Phishing Link", text: "Amazon order cancelled. Verify account at: amaz0n-in-verify.com" },
  { tag: "Legitimate", text: "HDFC OTP: 847291. Valid for 5 mins. Do NOT share with anyone." },
];

const FILE_EXAMPLES = [
  { tag: "Bank PDF", type: "pdf", text: "Suspicious Bank Statement.pdf" },
  { tag: "Mod APK", type: "apk", text: "Free_Netflix_Mod.apk" },
  { tag: "Invoice", type: "pdf", text: "Unpaid_Invoice_Urgent.pdf" },
  { tag: "System Update", type: "apk", text: "System_Update_v2.apk" },
  { tag: "WhatsApp Gold", type: "apk", text: "WhatsApp_Gold_Premium.apk" },
];

const IMAGE_EXAMPLES = [
  { tag: "Bank Alert", url: "https://picsum.photos/seed/bank-scam/400/250", text: "Fake Bank KYC SMS Screenshot" },
  { tag: "Lottery Win", url: "https://picsum.photos/seed/lottery-scam/400/250", text: "Fake WhatsApp Lottery Image" },
  { tag: "Job Offer", url: "https://picsum.photos/seed/job-scam/400/250", text: "Suspicious Job Poster" },
];

export default function App() {
  const [input, setInput] = useState('');
  const [fileData, setFileData] = useState<{ base64: string; mimeType: string; name: string; size: number } | null>(null);
  const [preview, setPreview] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [groundingLinks, setGroundingLinks] = useState<{ title: string; uri: string }[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [showHistory, setShowHistory] = useState(false);
  const [scanMode, setScanMode] = useState<'message' | 'file'>('message');
  
  const fileInputRef = useRef<HTMLInputElement>(null);
  const resultRef = useRef<HTMLDivElement>(null);

  // Load history from localStorage
  useEffect(() => {
    const savedHistory = localStorage.getItem('scamshield_history');
    if (savedHistory) {
      try {
        setHistory(JSON.parse(savedHistory));
      } catch (e) {
        console.error("Failed to parse history", e);
      }
    }
  }, []);

  // Save history to localStorage
  useEffect(() => {
    localStorage.setItem('scamshield_history', JSON.stringify(history));
  }, [history]);

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      const base64 = (event.target?.result as string).split(',')[1];
      setFileData({ 
        base64, 
        mimeType: file.type || (file.name.endsWith('.apk') ? 'application/vnd.android.package-archive' : 'application/octet-stream'), 
        name: file.name,
        size: file.size
      });
      
      if (file.type.startsWith('image/')) {
        setPreview(event.target?.result as string);
      } else {
        setPreview(null);
      }
    };
    reader.readAsDataURL(file);
  };

  const removeFile = (e: React.MouseEvent) => {
    e.stopPropagation();
    setFileData(null);
    setPreview(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const runScan = async () => {
    if (!input.trim() && !fileData) {
      setError("Please provide a message or upload a file (Image, PDF, or APK).");
      return;
    }

    setLoading(true);
    setError(null);
    setResult(null);
    setGroundingLinks([]);

    try {
      const model = "gemini-3-flash-preview";
      let contextInfo = input;
      if (fileData) {
        contextInfo += `\n[Attached File: ${fileData.name} (${(fileData.size / 1024).toFixed(2)} KB)]`;
      }

      const prompt = `You are ScamShield, a high-level AI security agent. 
Analyze the provided message, image, or file for threats (scams, phishing, fraud, malware).

CRITICAL INSTRUCTIONS FOR FILES:
1. If it's a PDF: Scan the content for suspicious URLs, phishing attempts, fake invoices, or urgent threats.
2. If it's an APK: Analyze the filename, size, and context. Look for patterns like "Free Premium", "System Update" from unofficial sources, or names mimicking popular apps (e.g., "WhatsApp_Gold.apk").
3. If it's an Image: Perform OCR and visual analysis to detect fake bank alerts, lottery wins, or job fraud posters.

Use Google Search to verify any URLs, phone numbers, or company names mentioned in the input.
Check if the URLs are official or if the message matches known scam templates reported online.

Reply ONLY in this JSON format:
{
  "verdict": "SAFE" or "UNSAFE",
  "threatLevel": "SCAM" or "SUSPICIOUS" or "CLEAN",
  "confidence": 0-100,
  "scam_type": "string or null",
  "analysis": "2-3 sentences explaining why",
  "risk_indicators": ["list of specific red flags found"],
  "actions": ["action1", "action2", "action3"],
  "web_intelligence": {
    "source_verification": "Details about whether the link/sender is official",
    "reported_incidents": "Mention if similar scams are reported on the web",
    "official_links": ["list of real official URLs for the mentioned service"]
  }
}

Input: ${contextInfo}`;

      const parts: any[] = [{ text: prompt }];
      if (fileData) {
        // Gemini supports PDF and Images. APK is sent as metadata in prompt.
        if (fileData.mimeType.includes('pdf') || fileData.mimeType.startsWith('image/')) {
          parts.push({
            inlineData: {
              data: fileData.base64,
              mimeType: fileData.mimeType
            }
          });
        }
      }

      const response = await genAI.models.generateContent({
        model,
        contents: [{ parts }],
        config: {
          tools: [{ googleSearch: {} }]
        }
      });

      const text = response.text || "";
      const cleanedText = text.replace(/```json|```/gi, '').trim();
      const parsed = JSON.parse(cleanedText) as ScanResult;
      setResult(parsed);

      // Add to history
      const newHistoryItem: HistoryItem = {
        id: Math.random().toString(36).substr(2, 9),
        timestamp: Date.now(),
        input: input || (fileData ? `File: ${fileData.name}` : "Unknown"),
        hasFile: !!fileData,
        result: parsed
      };
      setHistory(prev => [newHistoryItem, ...prev].slice(0, 20)); // Keep last 20

      // Extract grounding links if available
      const chunks = response.candidates?.[0]?.groundingMetadata?.groundingChunks;
      if (chunks) {
        const links = chunks
          .filter(c => c.web)
          .map(c => ({ title: c.web?.title || 'Source', uri: c.web?.uri || '' }));
        setGroundingLinks(links);
      }
      
      setTimeout(() => {
        resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 100);
    } catch (err) {
      console.error(err);
      setError("Failed to analyze. Please check your connection and try again.");
    } finally {
      setLoading(false);
    }
  };

  const useExample = (text: string) => {
    setInput(text);
    setFileData(null);
    setPreview(null);
    setResult(null);
    setError(null);
  };

  const useImageExample = async (url: string) => {
    setLoading(true);
    try {
      const response = await fetch(url);
      const blob = await response.blob();
      const reader = new FileReader();
      reader.onloadend = () => {
        const base64 = (reader.result as string).split(',')[1];
        setFileData({ 
          base64, 
          mimeType: blob.type, 
          name: url.split('/').pop() || 'example.jpg',
          size: blob.size
        });
        setPreview(reader.result as string);
        setInput('');
        setResult(null);
        setError(null);
        setLoading(false);
      };
      reader.readAsDataURL(blob);
    } catch (e) {
      console.error("Failed to load image example", e);
      setError("Failed to load image example.");
      setLoading(false);
    }
  };

  const clearHistory = () => {
    setHistory([]);
    localStorage.removeItem('scamshield_history');
  };

  const loadFromHistory = (item: HistoryItem) => {
    setResult(item.result);
    setInput(item.input);
    setShowHistory(false);
    setTimeout(() => {
      resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 100);
  };

  return (
    <div className="min-h-screen font-sans selection:bg-cyan/30 pb-20">
      <div className="dot-grid" />
      <div className="scanlines" />

      <main className="relative z-10 max-w-[700px] mx-auto px-5 py-10">
        
        {/* SECTION 1 — HEADER */}
        <header className="flex items-center gap-4 pb-6 mb-8 border-b border-border relative">
          <div className="w-[52px] h-[52px] bg-white border border-cyan/20 rounded-[14px] flex items-center justify-center text-2xl relative overflow-hidden shadow-sm">
            <Shield className="text-cyan w-6 h-6" />
            <div className="absolute inset-0 border border-cyan/40 rounded-[14px] animate-logo-glow" />
          </div>
          
          <div className="flex-1">
            <h1 className="font-mono text-[22px] font-bold text-text tracking-tight">
              Scam<span className="text-cyan">Shield</span> AI
            </h1>
            <p className="font-mono text-[10px] text-text3 tracking-[0.14em] uppercase mt-1">
              AI-POWERED THREAT DETECTION · INDIA
            </p>
            
            {/* History Button */}
            <button 
              onClick={() => setShowHistory(true)}
              className="mt-2 flex items-center gap-1.5 font-mono text-[10px] text-cyan hover:text-cyan/70 transition-colors uppercase tracking-widest font-bold"
            >
              <History size={12} />
              View Scan History
            </button>
          </div>

          <div className="flex items-center gap-2 font-mono text-[10px] text-green tracking-widest uppercase font-bold">
            <div className="w-1.5 h-1.5 bg-green rounded-full shadow-[0_0_8px_#10b981] animate-pulse-opacity" />
            ONLINE
          </div>

          <div className="absolute bottom-[-1px] left-0 w-24 h-[2px] bg-cyan shadow-[0_0_12px_rgba(2,132,199,0.5)]" />
        </header>

        {/* HOW IT WORKS SECTION */}
        <section className="mb-10 grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="glass-card rounded-2xl p-5 relative overflow-hidden group transition-all hover:translate-y-[-2px]">
            <div className="absolute top-0 right-0 p-2 opacity-10 group-hover:opacity-20 transition-opacity">
              <Camera size={40} className="text-cyan" />
            </div>
            <div className="font-mono text-[10px] text-cyan uppercase tracking-widest mb-2 flex items-center gap-2">
              <span className="w-5 h-5 rounded-full bg-cyan/10 flex items-center justify-center text-[9px] border border-cyan/20">01</span>
              AI Scan
            </div>
            <p className="text-[11px] text-text2 leading-relaxed">
              Our agent reads your message, scans screenshots, and analyzes <span className="text-cyan font-bold underline decoration-cyan/30 underline-offset-2">PDF/APK</span> files for hidden threats.
            </p>
          </div>

          <div className="glass-card rounded-2xl p-5 relative overflow-hidden group transition-all hover:translate-y-[-2px]">
            <div className="absolute top-0 right-0 p-2 opacity-10 group-hover:opacity-20 transition-opacity">
              <Globe size={40} className="text-cyan" />
            </div>
            <div className="font-mono text-[10px] text-cyan uppercase tracking-widest mb-2 flex items-center gap-2">
              <span className="w-5 h-5 rounded-full bg-cyan/10 flex items-center justify-center text-[9px] border border-cyan/20">02</span>
              Web Check
            </div>
            <p className="text-[11px] text-text2 leading-relaxed">
              We verify links, phone numbers, and company names against live web data to find reported <span className="text-cyan font-bold underline decoration-cyan/30 underline-offset-2">scam databases</span>.
            </p>
          </div>

          <div className="glass-card rounded-2xl p-5 relative overflow-hidden group transition-all hover:translate-y-[-2px]">
            <div className="absolute top-0 right-0 p-2 opacity-10 group-hover:opacity-20 transition-opacity">
              <Shield size={40} className="text-cyan" />
            </div>
            <div className="font-mono text-[10px] text-cyan uppercase tracking-widest mb-2 flex items-center gap-2">
              <span className="w-5 h-5 rounded-full bg-cyan/10 flex items-center justify-center text-[9px] border border-cyan/20">03</span>
              Verdict
            </div>
            <p className="text-[11px] text-text2 leading-relaxed">
              You get a clear <span className="text-green font-bold">SAFE</span> or <span className="text-red font-bold">UNSAFE</span> verdict with expert action steps to stay protected.
            </p>
          </div>
        </section>

        {/* SCAN MODE TOGGLE */}
        <div className="flex glass-card rounded-2xl p-1.5 mb-8">
          <button 
            onClick={() => setScanMode('message')}
            className={`flex-1 py-3 rounded-xl font-mono text-[11px] font-bold tracking-widest uppercase transition-all ${scanMode === 'message' ? 'bg-cyan text-white shadow-lg shadow-cyan/30' : 'text-text3 hover:text-cyan hover:bg-cyan/5'}`}
          >
            Message Scan
          </button>
          <button 
            onClick={() => setScanMode('file')}
            className={`flex-1 py-3 rounded-xl font-mono text-[11px] font-bold tracking-widest uppercase transition-all ${scanMode === 'file' ? 'bg-cyan text-white shadow-lg shadow-cyan/30' : 'text-text3 hover:text-cyan hover:bg-cyan/5'}`}
          >
            File Scanner (APK/PDF)
          </button>
        </div>

        {/* SECTION 2 — INPUT CARD */}
        <section className="glass-card rounded-3xl p-8 mb-4 transition-all focus-within:ring-2 focus-within:ring-cyan/20">
          <div className="flex items-center gap-3 font-mono text-[11px] text-cyan font-bold tracking-[0.2em] uppercase mb-6">
            <div className="w-1 h-4 bg-cyan rounded-full shadow-[0_0_12px_rgba(2,132,199,0.6)]" />
            {scanMode === 'message' ? 'ANALYZE MESSAGE OR SMS' : 'SCAN APK OR PDF FILE'}
          </div>

          {scanMode === 'message' ? (
            <textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder='Paste suspicious message, SMS or WhatsApp text here...&#10;&#10;e.g. "Your SBI account will be blocked. Verify: sbi-kyc.in/verify"'
              className="w-full bg-bg3 border border-border rounded-xl text-text font-sans text-sm leading-relaxed p-4 min-height-[120px] resize-none outline-none transition-all focus:border-cyan/40 placeholder:text-text3"
              rows={5}
            />
          ) : (
            <div 
              onClick={() => fileInputRef.current?.click()}
              className={`border-2 border-dashed border-border rounded-2xl p-10 text-center cursor-pointer transition-all bg-bg3 relative group ${fileData ? 'p-6 border-cyan/40 bg-cyan/[0.02]' : 'hover:border-cyan hover:bg-cyan/[0.03]'}`}
            >
              <input 
                type="file" 
                ref={fileInputRef} 
                onChange={handleFileUpload} 
                accept="image/*,.pdf,.apk" 
                className="hidden" 
              />
              
              {fileData ? (
                <div className="relative flex items-center gap-4 bg-white p-4 rounded-xl border border-border shadow-sm">
                  {preview ? (
                    <img src={preview} alt="Preview" className="w-20 h-20 object-cover rounded-lg border border-border" />
                  ) : (
                    <div className="w-20 h-20 bg-bg3 rounded-lg border border-border flex items-center justify-center text-cyan">
                      {fileData.name.endsWith('.pdf') ? <FileText size={40} /> : 
                       fileData.name.endsWith('.apk') ? <FileCode size={40} /> : 
                       <FileWarning size={40} />}
                    </div>
                  )}
                  <div className="flex-1 text-left overflow-hidden">
                    <p className="font-mono text-[12px] text-text font-bold truncate">{fileData.name}</p>
                    <p className="font-mono text-[10px] text-text3 uppercase tracking-widest mt-1">
                      {(fileData.size / 1024).toFixed(1)} KB · {fileData.mimeType.split('/')[1].toUpperCase()}
                    </p>
                    <div className="mt-2 flex items-center gap-1.5 text-[10px] text-cyan font-bold uppercase tracking-tighter">
                      <Shield size={12} />
                      Ready for deep scan
                    </div>
                  </div>
                  <button 
                    onClick={removeFile}
                    className="w-10 h-10 bg-red/10 text-red border border-red/20 rounded-full flex items-center justify-center hover:bg-red hover:text-white transition-all"
                  >
                    <X size={20} />
                  </button>
                </div>
              ) : (
                <div className="py-4">
                  <div className="w-16 h-16 bg-white rounded-full flex items-center justify-center mx-auto mb-4 shadow-sm border border-border group-hover:scale-110 transition-transform">
                    <Camera className="text-text3 group-hover:text-cyan transition-colors" size={28} />
                  </div>
                  <p className="font-mono text-[13px] text-text font-bold mb-1">
                    Drop your <span className="text-cyan">APK or PDF</span> here
                  </p>
                  <p className="font-mono text-[10px] text-text3 uppercase tracking-widest">
                    Or click to browse files
                  </p>
                </div>
              )}
            </div>
          )}

          {scanMode === 'message' && (
            <>
              <div className="flex items-center gap-3 my-4">
                <div className="flex-1 h-[1px] bg-border" />
                <span className="font-mono text-[10px] text-text3 tracking-widest uppercase">OR ATTACH SCREENSHOT</span>
                <div className="flex-1 h-[1px] bg-border" />
              </div>

              <div 
                onClick={() => fileInputRef.current?.click()}
                className={`border-1.5 border-dashed border-border rounded-xl p-4 text-center cursor-pointer transition-all bg-bg3 relative group ${fileData ? 'p-3 border-cyan/40' : 'hover:border-cyan hover:bg-cyan/[0.03]'}`}
              >
                <input 
                  type="file" 
                  ref={fileInputRef} 
                  onChange={handleFileUpload} 
                  accept="image/*" 
                  className="hidden" 
                />
                
                {fileData ? (
                  <div className="relative flex items-center gap-3 bg-white p-2 rounded-lg border border-border">
                    {preview ? (
                      <img src={preview} alt="Preview" className="w-12 h-12 object-cover rounded-md border border-border" />
                    ) : (
                      <div className="w-12 h-12 bg-bg3 rounded-md border border-border flex items-center justify-center text-cyan">
                        <FileWarning size={24} />
                      </div>
                    )}
                    <div className="flex-1 text-left overflow-hidden">
                      <p className="font-mono text-[10px] text-text font-bold truncate">{fileData.name}</p>
                    </div>
                    <button 
                      onClick={removeFile}
                      className="w-6 h-6 bg-red/10 text-red border border-red/20 rounded-full flex items-center justify-center hover:bg-red hover:text-white transition-all"
                    >
                      <X size={12} />
                    </button>
                  </div>
                ) : (
                  <div className="flex items-center justify-center gap-2">
                    <Camera className="text-text3 group-hover:text-cyan transition-colors" size={18} />
                    <p className="font-mono text-[10px] text-text3 uppercase tracking-widest">
                      Upload Screenshot
                    </p>
                  </div>
                )}
              </div>
            </>
          )}
        </section>

        {/* SECTION 3 — SCAN BUTTON */}
        <button
          onClick={runScan}
          disabled={loading}
          className="w-full p-[18px] bg-cyan border border-cyan rounded-2xl text-white font-mono text-[14px] font-bold tracking-widest uppercase cursor-pointer relative overflow-hidden group disabled:bg-bg3 disabled:border-border disabled:text-text3 disabled:cursor-not-allowed shadow-xl shadow-cyan/20 transition-all hover:shadow-cyan/40 active:scale-[0.98]"
        >
          <div className="absolute inset-0 bg-white/10 transform scale-x-0 origin-left transition-transform duration-300 group-hover:scale-x-100 group-disabled:hidden" />
          <span className="relative z-10 flex items-center justify-center gap-3">
            <RotateCw className={`w-5 h-5 ${loading ? 'animate-spin' : ''}`} />
            RUN DEEP SCAN
          </span>
        </button>

        {error && (
          <motion.div 
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className="mt-3 p-3 bg-red/10 border border-red/20 rounded-lg font-mono text-xs text-red"
          >
            ⚠ {error}
          </motion.div>
        )}

        {/* SECTION 4 — LOADING STATE */}
        <AnimatePresence>
          {loading && (
            <motion.div 
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              className="mt-4 glass-card rounded-3xl p-12 text-center"
            >
              <div className="w-14 h-14 border-4 border-cyan/10 border-t-cyan rounded-full animate-spin-fast mx-auto mb-6 shadow-[0_0_24px_rgba(2,132,199,0.2)]" />
              <p className="font-mono text-[12px] text-cyan font-bold tracking-[0.2em] animate-pulse-opacity">
                [ ANALYZING THREAT VECTORS... ]
              </p>
            </motion.div>
          )}
        </AnimatePresence>

        {/* SECTION 5 — RESULT CARD */}
        <AnimatePresence>
          {result && (
            <motion.div 
              ref={resultRef}
              initial={{ opacity: 0, y: 16 }}
              animate={{ opacity: 1, y: 0 }}
              className="mt-4 glass-card rounded-3xl overflow-hidden"
            >
              {/* PRIMARY VERDICT HEADER */}
              <div className={`p-8 px-10 flex items-center gap-6 border-b border-border ${
                result.verdict === 'UNSAFE' ? 'bg-red/5 border-b-red/20' : 'bg-green/5 border-b-green/20'
              }`}>
                <div className="text-4xl">
                  {result.verdict === 'UNSAFE' ? <AlertOctagon className="text-red w-10 h-10" /> : <CheckCircle2 className="text-green w-10 h-10" />}
                </div>
                
                <div>
                  <div className="font-mono text-[10px] text-text3 tracking-[0.2em] uppercase mb-1">Primary Verdict</div>
                  <div className={`font-mono text-3xl font-bold tracking-tighter ${
                    result.verdict === 'UNSAFE' ? 'text-red' : 'text-green'
                  }`}>
                    {result.verdict}
                  </div>
                </div>

                <div className={`ml-auto px-4 py-2 rounded-full font-mono text-[12px] font-bold border ${
                  result.verdict === 'UNSAFE' ? 'bg-red/10 text-red border-red/20' : 'bg-green/10 text-green border-green/20'
                }`}>
                  {result.confidence}% CONFIDENCE
                </div>
              </div>

              <div className="p-6 px-8">
                {/* THREAT CLASSIFICATION */}
                <div className="mb-6 pb-6 border-b border-border flex items-center justify-between">
                  <div>
                    <div className="font-mono text-[10px] text-text3 tracking-[0.15em] uppercase mb-2.5">Threat Classification</div>
                    <span className={`inline-block px-3 py-1 rounded-md font-mono text-[11px] font-bold border ${
                      result.threatLevel === 'SCAM' ? 'bg-red/10 text-red border-red/20' : 
                      result.threatLevel === 'SUSPICIOUS' ? 'bg-yellow/10 text-yellow border-yellow/20' : 
                      'bg-green/10 text-green border-green/20'
                    }`}>
                      {result.scam_type || result.threatLevel}
                    </span>
                  </div>
                  
                  {/* INFO SYMBOL FOR WEB INTELLIGENCE */}
                  <div className="flex flex-col items-end">
                    <div className="flex items-center gap-1.5 text-cyan font-mono text-[10px] uppercase tracking-widest mb-2">
                      <Globe size={12} />
                      Web Intelligence
                    </div>
                    <div className="group relative">
                      <div className="w-8 h-8 rounded-full bg-cyan/10 border border-cyan/20 flex items-center justify-center text-cyan cursor-help">
                        <Info size={18} />
                      </div>
                      <div className="absolute bottom-full right-0 mb-2 w-48 p-2 bg-bg3 border border-border rounded text-[9px] text-text2 normal-case tracking-normal opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none z-50 shadow-xl">
                        Our agent performs a live Google Search to verify URLs, phone numbers, and check for reported scam incidents.
                      </div>
                    </div>
                  </div>
                </div>

                {/* ANALYSIS */}
                <div className="mb-6 pb-6 border-b border-border">
                  <div className="font-mono text-[10px] text-text3 tracking-[0.15em] uppercase mb-2.5">Full Analysis</div>
                  <p className="text-sm text-text leading-relaxed font-sans">
                    {result.analysis}
                  </p>
                </div>

                {/* RISK INDICATORS */}
                <div className="mb-6 pb-6 border-b border-border">
                  <div className="font-mono text-[10px] text-text3 tracking-[0.15em] uppercase mb-2.5">Detection Logic (Red Flags)</div>
                  <div className="flex flex-wrap gap-2">
                    {result.risk_indicators.map((indicator, i) => (
                      <div key={i} className="px-2 py-1 bg-red/5 border border-red/10 rounded text-[10px] text-red/80 flex items-center gap-1.5">
                        <AlertTriangle size={10} />
                        {indicator}
                      </div>
                    ))}
                  </div>
                </div>

                {/* WEB INTELLIGENCE DETAILS */}
                {result.web_intelligence && (
                  <div className="mb-6 pb-6 border-b border-border bg-bg3/50 p-4 rounded-xl border-cyan/10">
                    <div className="flex items-center gap-2 font-mono text-[10px] text-cyan tracking-[0.15em] uppercase mb-3">
                      <Info size={14} />
                      Deep Web Insights
                    </div>
                    <div className="space-y-3">
                      <div>
                        <div className="text-[10px] text-text3 uppercase font-bold mb-1">Source Verification</div>
                        <p className="text-xs text-text2">{result.web_intelligence.source_verification}</p>
                      </div>
                      <div>
                        <div className="text-[10px] text-text3 uppercase font-bold mb-1">Reported Incidents</div>
                        <p className="text-xs text-text2">{result.web_intelligence.reported_incidents}</p>
                      </div>
                      {result.web_intelligence.official_links.length > 0 && (
                        <div>
                          <div className="text-[10px] text-text3 uppercase font-bold mb-1">Official Links</div>
                          <div className="flex flex-wrap gap-2 mt-1">
                            {result.web_intelligence.official_links.map((link, i) => (
                              <a key={i} href={link} target="_blank" rel="noopener noreferrer" className="text-[10px] text-cyan hover:underline flex items-center gap-1">
                                {link.replace(/^https?:\/\//, '').split('/')[0]} <ExternalLink size={8} />
                              </a>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* GROUNDING SOURCES */}
                {groundingLinks.length > 0 && (
                  <div className="mb-6 pb-6 border-b border-border">
                    <div className="font-mono text-[10px] text-text3 tracking-[0.15em] uppercase mb-2.5">Verified Sources</div>
                    <div className="flex flex-wrap gap-2">
                      {groundingLinks.map((link, i) => (
                        <a 
                          key={i} 
                          href={link.uri} 
                          target="_blank" 
                          rel="noopener noreferrer"
                          className="px-2 py-1 bg-bg3 border border-border rounded text-[10px] text-text2 hover:text-cyan hover:border-cyan transition-colors flex items-center gap-1.5"
                        >
                          <ExternalLink size={10} />
                          {link.title}
                        </a>
                      ))}
                    </div>
                  </div>
                )}

                {/* ACTIONS */}
                <div>
                  <div className="font-mono text-[10px] text-text3 tracking-[0.15em] uppercase mb-2.5">Recommended Actions</div>
                  <ul className="space-y-2">
                    {result.actions.map((action, i) => (
                      <li key={i} className="flex items-start gap-2.5 text-sm text-text leading-relaxed">
                        <ChevronRight className="text-cyan w-4 h-4 mt-0.5 flex-shrink-0" />
                        {action}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* SECTION 6 — EXAMPLE PILLS */}
        <section className="mt-16 p-8 glass-card rounded-3xl">
          <div className="font-mono text-[11px] text-cyan font-bold tracking-widest uppercase mb-6 flex items-center gap-3">
            <div className="w-2 h-2 bg-cyan rounded-full shadow-[0_0_8px_rgba(2,132,199,0.5)]" />
            // TEST WITH {scanMode === 'message' ? 'MESSAGES' : 'FILES'}
          </div>
          
          {scanMode === 'message' ? (
            <>
              <div className="flex flex-wrap gap-2 mb-6">
                {EXAMPLES.map((ex, i) => (
                  <button
                    key={i}
                    onClick={() => useExample(ex.text)}
                    className="px-3.5 py-2 bg-bg3 border border-border rounded-lg text-xs text-text2 text-left transition-all hover:border-cyan hover:text-cyan hover:bg-cyan/[0.04] group"
                  >
                    <span className="font-mono text-[10px] text-text3 block mb-0.5 group-hover:text-cyan/70">{ex.tag}</span>
                    {ex.text.length > 40 ? ex.text.substring(0, 40) + '...' : ex.text}
                  </button>
                ))}
              </div>

              <div className="font-mono text-[10px] text-text3 tracking-widest uppercase mb-3">// EXAMPLE SCREENSHOTS</div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                {IMAGE_EXAMPLES.map((ex, i) => (
                  <button
                    key={i}
                    onClick={() => useImageExample(ex.url)}
                    className="bg-bg3 border border-border rounded-xl overflow-hidden text-left transition-all hover:border-cyan group"
                  >
                    <div className="h-24 overflow-hidden relative">
                      <img src={ex.url} alt={ex.tag} className="w-full h-full object-cover group-hover:scale-110 transition-transform duration-500" referrerPolicy="no-referrer" />
                      <div className="absolute inset-0 bg-black/10 group-hover:bg-transparent transition-colors" />
                      <div className="absolute top-2 left-2 px-1.5 py-0.5 bg-white/90 border border-border rounded font-mono text-[8px] text-cyan uppercase">
                        {ex.tag}
                      </div>
                    </div>
                    <div className="p-2.5">
                      <p className="text-[10px] text-text2 group-hover:text-text transition-colors leading-tight">
                        {ex.text}
                      </p>
                    </div>
                  </button>
                ))}
              </div>
            </>
          ) : (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {FILE_EXAMPLES.map((ex, i) => (
                  <button
                    key={i}
                    onClick={() => {
                      setInput(`Analyzing ${ex.text}...`);
                      setError("Please upload a real file to scan. These are just name examples.");
                    }}
                    className="bg-bg3 border border-border rounded-xl p-4 text-left transition-all hover:border-cyan group flex items-center gap-4"
                  >
                    <div className="w-12 h-12 bg-white rounded-lg border border-border flex items-center justify-center text-cyan group-hover:bg-cyan/10 transition-colors">
                      {ex.type === 'pdf' ? <FileText size={24} /> : <FileCode size={24} />}
                    </div>
                    <div className="overflow-hidden">
                      <span className="font-mono text-[10px] text-text3 block mb-0.5 group-hover:text-cyan/70 uppercase tracking-widest">{ex.tag}</span>
                      <p className="text-[11px] text-text2 group-hover:text-text transition-colors leading-tight truncate font-bold">
                        {ex.text}
                      </p>
                    </div>
                  </button>
                ))}
              </div>
              <div className="mt-4 p-4 bg-cyan/5 border border-cyan/10 rounded-xl">
                <p className="text-[10px] text-cyan font-mono leading-relaxed">
                  <Shield size={10} className="inline mr-1" />
                  Our AI analyzes APK filenames for malware patterns and scans PDF text for phishing links and urgent fraud language.
                </p>
              </div>
            </>
          )}
        </section>

      </main>

      {/* HISTORY MODAL */}
      <AnimatePresence>
        {showHistory && (
          <div className="fixed inset-0 z-[10000] flex items-center justify-center p-5">
            <motion.div 
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => setShowHistory(false)}
              className="absolute inset-0 bg-bg/80 backdrop-blur-sm"
            />
            <motion.div 
              initial={{ opacity: 0, scale: 0.95, y: 20 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: 20 }}
              className="relative w-full max-w-[500px] glass-card rounded-3xl overflow-hidden shadow-2xl"
            >
              <div className="p-6 border-b border-border flex items-center justify-between bg-white/40">
                <div className="flex items-center gap-2 font-mono text-xs text-cyan font-bold uppercase tracking-widest">
                  <History size={18} />
                  Scan History
                </div>
                <div className="flex items-center gap-4">
                  <button 
                    onClick={clearHistory}
                    className="text-text3 hover:text-red transition-colors"
                    title="Clear History"
                  >
                    <Trash2 size={18} />
                  </button>
                  <button 
                    onClick={() => setShowHistory(false)}
                    className="text-text3 hover:text-cyan transition-colors"
                  >
                    <X size={24} />
                  </button>
                </div>
              </div>

              <div className="max-h-[450px] overflow-y-auto p-5 space-y-4">
                {history.length === 0 ? (
                  <div className="py-16 text-center text-text3 font-mono text-xs uppercase tracking-widest opacity-60">
                    No history found
                  </div>
                ) : (
                  history.map((item) => (
                    <button
                      key={item.id}
                      onClick={() => loadFromHistory(item)}
                      className="w-full p-5 bg-white/50 border border-border rounded-2xl text-left hover:border-cyan/50 hover:bg-white/80 transition-all group shadow-sm"
                    >
                      <div className="flex items-center justify-between mb-3">
                        <span className={`px-2.5 py-1 rounded-md font-mono text-[10px] font-bold border ${
                          item.result.verdict === 'UNSAFE' ? 'bg-red/10 text-red border-red/20' : 'bg-green/10 text-green border-green/20'
                        }`}>
                          {item.result.verdict}
                        </span>
                        <span className="text-[10px] text-text3 font-mono font-medium">
                          {new Date(item.timestamp).toLocaleString()}
                        </span>
                      </div>
                      <p className="text-[13px] text-text line-clamp-2 mb-2 leading-relaxed">
                        {item.hasImage && <Camera size={12} className="inline mr-1.5 text-cyan" />}
                        {item.input}
                      </p>
                      <div className="flex items-center gap-1.5 text-[10px] text-cyan font-bold uppercase tracking-widest opacity-0 group-hover:opacity-100 transition-all">
                        View Details <ChevronRight size={12} />
                      </div>
                    </button>
                  ))
                )}
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}
