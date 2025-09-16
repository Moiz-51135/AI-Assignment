"""
VM Traffic Detection System
Task 1: Rules-based VM Traffic Detection

This package provides rules-based detection for fraudulent VM/VoIP traffic
by analyzing call transcripts and metadata.
"""

__version__ = "1.0.0"
__author__ = "VM Traffic Detection System"

from .loader import load_transcript_file, parse_transcript_content
from .rules import DetectionEngine
from .engine import VMTrafficDetector
from .utils import (
    calculate_digit_ratio,
    calculate_call_duration,
    normalize_transcript,
    extract_country_code,
    is_single_word_response
)

__all__ = [
    "load_transcript_file",
    "parse_transcript_content", 
    "DetectionEngine",
    "VMTrafficDetector",
    "calculate_digit_ratio",
    "calculate_call_duration",
    "normalize_transcript",
    "extract_country_code",
    "is_single_word_response"
]
