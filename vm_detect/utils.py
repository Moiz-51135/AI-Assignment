"""
Utility functions for VM Traffic Detection System
Task 1: Rules-based VM Traffic Detection

This module provides helper functions for text processing, 
call analysis, and data manipulation.
"""

import re
import string
from typing import List, Tuple, Optional
from datetime import datetime


def normalize_transcript(text: str) -> str:
    """
    Normalize transcript text by removing extra whitespace and converting to lowercase.
    
    Args:
        text: Raw transcript text
        
    Returns:
        Normalized text string
    """
    if not text:
        return ""
    
    # Remove extra whitespace and normalize
    text = re.sub(r'\s+', ' ', text.strip())
    return text.lower()


def calculate_digit_ratio(text: str) -> float:
    """
    Calculate the ratio of numeric tokens to total tokens in the text.
    
    Args:
        text: Input text to analyze
        
    Returns:
        Ratio of numeric tokens (0.0 to 1.0)
    """
    if not text:
        return 0.0
    
    # Tokenize by splitting on whitespace and punctuation
    tokens = re.findall(r'\b\w+\b', text.lower())
    
    if not tokens:
        return 0.0
    
    # Count numeric tokens (containing only digits)
    numeric_tokens = sum(1 for token in tokens if token.isdigit())
    
    return numeric_tokens / len(tokens)


def calculate_call_duration(utterances: List[dict]) -> float:
    """
    Calculate call duration in seconds from utterances with timestamps.
    
    Args:
        utterances: List of utterance dicts with 'timestamp' field
        
    Returns:
        Duration in seconds
    """
    if not utterances:
        return 0.0
    
    # Extract timestamps and find the maximum
    timestamps = []
    for utterance in utterances:
        if 'timestamp' in utterance and utterance['timestamp'] is not None:
            timestamps.append(utterance['timestamp'])
    
    if not timestamps:
        return 0.0
    
    return max(timestamps)


def extract_country_code(phone_number: str) -> Optional[str]:
    """
    Extract country code from phone number.
    
    Args:
        phone_number: Phone number string (e.g., "972527114123")
        
    Returns:
        Country code string or None if not found
    """
    if not phone_number:
        return None
    
    # Remove any non-digit characters
    digits = re.sub(r'\D', '', phone_number)
    
    # Common country code patterns (1-4 digits)
    # This is a simplified approach - in production, use a proper phone number library
    if len(digits) >= 10:  # Minimum length for international number
        # Try 1-digit country codes (US, Canada)
        if digits.startswith('1') and len(digits) == 11:
            return '1'
        # Try 2-digit country codes (most common)
        elif len(digits) >= 10:
            return digits[:2]
        # Try 3-digit country codes
        elif len(digits) >= 11:
            return digits[:3]
    
    return None


def is_single_word_response(text: str) -> bool:
    """
    Check if text is a single word response commonly used in ASR scenarios.
    
    Args:
        text: Input text to check
        
    Returns:
        True if text is a single word response
    """
    if not text:
        return False
    
    # Common single word responses in ASR scenarios
    single_word_responses = {
        'hello', 'yes', 'no', 'ok', 'okay', 'sure', 'fine', 'good', 'bad',
        'hi', 'hey', 'thanks', 'thank', 'bye', 'goodbye', 'sorry', 'excuse',
        'what', 'who', 'where', 'when', 'why', 'how', 'stop', 'wait'
    }
    
    # Normalize and check
    normalized = normalize_transcript(text)
    words = re.findall(r'\b\w+\b', normalized)
    
    # Check if it's a single word and in our list
    return len(words) == 1 and words[0] in single_word_responses


def find_long_digit_sequences(text: str, min_length: int = 6) -> List[str]:
    """
    Find long digit sequences in text (potential phone numbers, codes, etc.).
    
    Args:
        text: Input text to search
        min_length: Minimum length of digit sequence to find
        
    Returns:
        List of found digit sequences
    """
    if not text:
        return []
    
    # Find sequences of digits with minimum length
    pattern = r'\d{' + str(min_length) + ',}'
    return re.findall(pattern, text)


def detect_repetitive_patterns(utterances: List[dict], min_repetitions: int = 3) -> bool:
    """
    Detect if the same utterance is repeated multiple times.
    
    Args:
        utterances: List of utterance dicts with 'text' field
        min_repetitions: Minimum number of repetitions to flag
        
    Returns:
        True if repetitive patterns detected
    """
    if len(utterances) < min_repetitions:
        return False
    
    # Count occurrences of each utterance text
    text_counts = {}
    for utterance in utterances:
        if 'text' in utterance and utterance['text']:
            text = normalize_transcript(utterance['text'])
            text_counts[text] = text_counts.get(text, 0) + 1
    
    # Check if any text appears at least min_repetitions times
    return any(count >= min_repetitions for count in text_counts.values())


def parse_timestamp(timestamp_str: str) -> Optional[float]:
    """
    Parse timestamp string to seconds.
    
    Args:
        timestamp_str: Timestamp in format like "(0:05)" or "0:05"
        
    Returns:
        Seconds as float or None if parsing fails
    """
    if not timestamp_str:
        return None
    
    try:
        # Remove parentheses and whitespace
        clean_timestamp = re.sub(r'[()\s]', '', timestamp_str)
        
        # Handle format like "0:05" or "1:23"
        if ':' in clean_timestamp:
            parts = clean_timestamp.split(':')
            if len(parts) == 2:
                minutes = int(parts[0])
                seconds = int(parts[1])
                return minutes * 60 + seconds
        
        # Handle format like "65" (seconds only)
        elif clean_timestamp.isdigit():
            return float(clean_timestamp)
            
    except (ValueError, IndexError):
        pass
    
    return None


def extract_phone_numbers(text: str) -> List[str]:
    """
    Extract phone number patterns from text.
    
    Args:
        text: Input text to search
        
    Returns:
        List of found phone number patterns
    """
    if not text:
        return []
    
    # Common phone number patterns
    patterns = [
        r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',  # US format: 123-456-7890
        r'\b\d{10,15}\b',  # International format: 10-15 digits
        r'\b\+?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,4}\b'  # Flexible format
    ]
    
    phone_numbers = []
    for pattern in patterns:
        matches = re.findall(pattern, text)
        phone_numbers.extend(matches)
    
    return list(set(phone_numbers))  # Remove duplicates


def is_automated_message(text: str) -> bool:
    """
    Check if text contains phrases typical of automated messages.
    
    Args:
        text: Input text to check
        
    Returns:
        True if automated message patterns detected
    """
    if not text:
        return False
    
    normalized = normalize_transcript(text)
    
    # Common automated message phrases
    automated_phrases = [
        'leave a phone number for a refund',
        'we will be back soon',
        'please hold',
        'your call is important to us',
        'all operators are busy',
        'please wait',
        'thank you for calling',
        'press 1 for',
        'press 2 for',
        'press star',
        'press pound',
        'voicemail system',
        'password you entered is incorrect',
        'please enter the',
        'to continue',
        'automated message',
        'system announcement'
    ]
    
    return any(phrase in normalized for phrase in automated_phrases)


def extract_specific_scam_keywords(text: str, scam_keywords: set) -> List[str]:
    """
    Extract specific scam keywords found in the text.
    
    Args:
        text: Input text to search
        scam_keywords: Set of scam keywords to look for
        
    Returns:
        List of found scam keywords
    """
    if not text:
        return []
    
    normalized = normalize_transcript(text)
    found_keywords = []
    
    for keyword in scam_keywords:
        if keyword in normalized:
            found_keywords.append(keyword)
    
    return found_keywords


def extract_caller_message(utterances: List[dict]) -> str:
    """
    Extract caller's message from utterances (assuming first speaker is caller).
    
    Args:
        utterances: List of utterance dictionaries
        
    Returns:
        Caller's message text
    """
    if not utterances:
        return ""
    
    # Simple heuristic: assume first few utterances are from caller
    caller_utterances = utterances[:len(utterances)//2] if len(utterances) > 2 else utterances[:1]
    
    caller_texts = [u.get('text', '') for u in caller_utterances if u.get('text')]
    return ' '.join(caller_texts)


def extract_recipient_message(utterances: List[dict]) -> str:
    """
    Extract recipient's message from utterances (assuming later utterances are from recipient).
    
    Args:
        utterances: List of utterance dictionaries
        
    Returns:
        Recipient's message text
    """
    if not utterances:
        return ""
    
    # Simple heuristic: assume later utterances are from recipient
    recipient_utterances = utterances[len(utterances)//2:] if len(utterances) > 2 else utterances[1:]
    
    recipient_texts = [u.get('text', '') for u in recipient_utterances if u.get('text')]
    return ' '.join(recipient_texts)


def extract_company_names(text: str) -> List[str]:
    """
    Extract company names from text.
    
    Args:
        text: Input text to search
        
    Returns:
        List of found company names
    """
    if not text:
        return []
    
    normalized = normalize_transcript(text)
    
    # Known company names from sample data (refined for accuracy)
    company_names = [
        # Clear scam companies
        'comboop', 'soundblast capital', 'express deliveries',
        'international health center', 'exchanger and hotline', 
        'guangfa bank', 'imperial global management',
        'blue rock capital', 'blue rock limited', 'ventum consult',
        'clarity capital', 'european rehabilitation agency',
        'valentine law', 'amazon web services',
        
        # Legitimate companies (should not be flagged as suspicious)
        'bekhterev institute',  # Medical institute
        'vasa project',  # Survey project
    ]
    
    found_companies = []
    for company in company_names:
        if company in normalized:
            found_companies.append(company)
    
    return found_companies


def extract_phone_numbers_from_text(text: str) -> List[str]:
    """
    Extract phone numbers mentioned in the transcript text.
    
    Args:
        text: Input text to search
        
    Returns:
        List of found phone numbers
    """
    if not text:
        return []
    
    # Find phone number patterns in text
    phone_patterns = [
        r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',  # US format
        r'\b\d{10,15}\b',  # International format
        r'\b\+?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,4}\b'
    ]
    
    phone_numbers = []
    for pattern in phone_patterns:
        matches = re.findall(pattern, text)
        phone_numbers.extend(matches)
    
    return list(set(phone_numbers))  # Remove duplicates


def extract_website_urls(text: str) -> List[str]:
    """
    Extract website URLs from text.
    
    Args:
        text: Input text to search
        
    Returns:
        List of found URLs
    """
    if not text:
        return []
    
    # Simple URL pattern
    url_pattern = r'\b\w+\.\w+\b'
    urls = re.findall(url_pattern, text)
    
    # Filter for likely websites
    website_urls = [url for url in urls if '.' in url and len(url) > 3]
    
    return list(set(website_urls))


def extract_codes_and_pins(text: str) -> List[str]:
    """
    Extract codes, PINs, and verification codes from text.
    
    Args:
        text: Input text to search
        
    Returns:
        List of found codes
    """
    if not text:
        return []
    
    # Patterns for codes and PINs
    code_patterns = [
        r'\b\d{4,8}\b',  # 4-8 digit codes
        r'\b[A-Z0-9]{4,8}\b',  # Alphanumeric codes
        r'\bcode\s+is\s+(\d+)\b',  # "code is 1234"
        r'\bpin\s+is\s+(\d+)\b',  # "pin is 1234"
        r'\bverification\s+code\s+(\d+)\b'  # "verification code 1234"
    ]
    
    codes = []
    for pattern in code_patterns:
        matches = re.findall(pattern, text, re.IGNORECASE)
        codes.extend(matches)
    
    return list(set(codes))
