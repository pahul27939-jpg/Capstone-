import os
import sys
from pathlib import Path

import torch
import numpy as np
from transformers import AutoTokenizer

# Ensure project root is on sys.path so that `models` and `backend` packages are importable
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from models.models import MultiChannelFusionNetwork

_model = None

def load_model(model_path: str = None):
    global _model
    if _model is None:
        # Resolve model path relative to project root when needed
        if model_path is None:
            model_path = ROOT / "models" / "multi_channel_phishing.pth"
        else:
            model_path = Path(model_path)
            if not model_path.is_absolute():
                model_path = ROOT / model_path

        _model = MultiChannelFusionNetwork(num_classes=3)
        state_dict = torch.load(model_path, map_location=torch.device('cpu'))
        _model.load_state_dict(state_dict, strict=False)  # Allow missing/unexpected keys
        _model.eval()
    return _model

def tokenize_url(url: str):
    tokenizer = AutoTokenizer.from_pretrained("distilbert-base-uncased")
    return tokenizer(
        url,
        padding="max_length",
        truncation=True,
        max_length=200,
        return_tensors="pt"
    )

def encode_chars(text: str, max_len: int):
    encoded = np.zeros(max_len, dtype=np.int64)
    for i, char in enumerate(text[:max_len]):
        val = ord(char)
        encoded[i] = val if val < 128 else 0
    return torch.tensor(encoded, dtype=torch.long).unsqueeze(0)

@torch.no_grad()
def predict(url: str, js_trace: str = ""):
    model = load_model("models/multi_channel_phishing.pth")
    
    # LLM channel
    encoded_url_llm = tokenize_url(url)
    
    # CNN channel
    encoded_url_char = encode_chars(url, 200)
    
    # LSTM channel (optional JS trace)
    encoded_js = encode_chars(js_trace or "", 500)
    
    # Inference
    outputs = model(encoded_url_llm['input_ids'], encoded_url_llm['attention_mask'], encoded_url_char, encoded_js)
    probs = torch.nn.functional.softmax(outputs, dim=1).squeeze(0).cpu().numpy()
    
    classes = {0: "Benign", 1: "Phishing", 2: "Malware"}
    pred_idx = np.argmax(probs)
    prediction = classes[pred_idx]
    
    return {
        "prediction": prediction,
        "probabilities": {classes[i]: float(probs[i]) for i in range(3)},
        "confidence": float(probs[pred_idx])
    }