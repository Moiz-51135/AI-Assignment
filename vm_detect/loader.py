"""
Data loader for VM Traffic Detection System
Task 1: Rules-based VM Traffic Detection

This module handles parsing of transcript files and extraction of call metadata.
"""

import os
import re
from typing import List, Dict, Optional, Tuple
from datetime import datetime
from .utils import parse_timestamp, normalize_transcript


def load_transcript_file(file_path: str) -> Dict:
    """
    Load and parse a single transcript file.
    
    Args:
        file_path: Path to the transcript file
        
    Returns:
        Dictionary containing parsed call data
    """
    try:
        with open(file_path, 'r', encoding='utf-8') as file:
            content = file.read().strip()
        
        return parse_transcript_content(content, file_path)
    
    except Exception as e:
        print(f"Error loading file {file_path}: {e}")
        return create_empty_call_record(file_path)


def parse_transcript_content(content: str, file_path: str = "") -> Dict:
    """
    Parse transcript content and extract call metadata.
    
    Args:
        content: Raw transcript content
        file_path: Optional file path for error reporting
        
    Returns:
        Dictionary containing parsed call data
    """
    lines = [line.strip() for line in content.split('\n') if line.strip()]
    
    if not lines:
        return create_empty_call_record(file_path)
    
    # Initialize call record
    call_record = {
        'call_id': generate_call_id(file_path),
        'a_number': None,
        'b_number': None,
        'start_time': None,
        'duration_seconds': 0.0,
        'transcript_text': '',
        'utterances': []
    }
    
    # Parse lines to extract metadata and utterances
    current_section = 'metadata'
    transcript_lines = []
    
    for line in lines:
        line = line.strip()
        if not line:
            continue
            
        # Check for caller/callee numbers
        if line.startswith('A#') or line.startswith('A-') or line.startswith('A:'):
            call_record['a_number'] = extract_phone_number(line)
        elif line.startswith('B#') or line.startswith('B-') or line.startswith('B:'):
            call_record['b_number'] = extract_phone_number(line)
        
        # Check for timestamp (date/time)
        elif is_timestamp_line(line):
            call_record['start_time'] = parse_datetime(line)
        
        # Check for utterance with timestamp
        elif is_utterance_line(line):
            utterance = parse_utterance(line)
            if utterance:
                call_record['utterances'].append(utterance)
                transcript_lines.append(utterance['text'])
        
        # Fallback: treat as transcript text
        else:
            transcript_lines.append(line)
    
    # Combine all transcript text
    call_record['transcript_text'] = ' '.join(transcript_lines)
    
    # Calculate duration from utterances
    if call_record['utterances']:
        call_record['duration_seconds'] = calculate_duration_from_utterances(call_record['utterances'])
    
    return call_record


def extract_phone_number(line: str) -> Optional[str]:
    """
    Extract phone number from a line starting with A#/B# etc.
    
    Args:
        line: Input line
        
    Returns:
        Extracted phone number or None
    """
    # Remove prefix (A#, B#, A-, B-, A:, B:, A NONE, etc.)
    line = re.sub(r'^[AB][#\-:]\s*', '', line)
    line = re.sub(r'^A\s+NONE\s*$', '', line, flags=re.IGNORECASE)
    
    # Handle special cases like "A NONE"
    if not line or line.upper().strip() == 'NONE':
        return None
    
    # Extract digits only
    digits = re.sub(r'\D', '', line)
    
    return digits if digits else None


def is_timestamp_line(line: str) -> bool:
    """
    Check if line contains a timestamp (date/time).
    
    Args:
        line: Input line
        
    Returns:
        True if line appears to be a timestamp
    """
    # Look for date patterns like "Jun 19, 2025, 10:38 AM"
    date_patterns = [
        r'\b[A-Za-z]{3}\s+\d{1,2},\s+\d{4}',  # Jun 19, 2025
        r'\b\d{1,2}/\d{1,2}/\d{4}',  # 19/06/2025
        r'\b\d{4}-\d{2}-\d{2}',  # 2025-06-19
    ]
    
    return any(re.search(pattern, line) for pattern in date_patterns)


def is_utterance_line(line: str) -> bool:
    """
    Check if line contains a timestamped utterance.
    
    Args:
        line: Input line
        
    Returns:
        True if line appears to be a timestamped utterance
    """
    # Look for patterns like "(0:00) Hello." or "(0:05) Yes."
    return bool(re.match(r'^\(\d+:\d+\)', line))


def parse_utterance(line: str) -> Optional[Dict]:
    """
    Parse a timestamped utterance line.
    
    Args:
        line: Input line like "(0:05) Hello there."
        
    Returns:
        Dictionary with timestamp and text, or None if parsing fails
    """
    # Extract timestamp and text
    match = re.match(r'^\((\d+:\d+)\)\s*(.*)$', line)
    if not match:
        return None
    
    timestamp_str = match.group(1)
    text = match.group(2).strip()
    
    # Parse timestamp to seconds
    timestamp_seconds = parse_timestamp(timestamp_str)
    
    if timestamp_seconds is None:
        return None
    
    return {
        'timestamp': timestamp_seconds,
        'text': text
    }


def parse_datetime(datetime_str: str) -> Optional[str]:
    """
    Parse datetime string to ISO format.
    
    Args:
        datetime_str: Input datetime string
        
    Returns:
        ISO formatted datetime string or None
    """
    try:
        # Handle format like "Jun 19, 2025, 10:38 AM"
        if ',' in datetime_str:
            # Try common formats
            formats = [
                '%b %d, %Y, %I:%M %p',  # Jun 19, 2025, 10:38 AM
                '%b %d, %Y, %H:%M',     # Jun 19, 2025, 10:38
                '%m/%d/%Y, %I:%M %p',   # 06/19/2025, 10:38 AM
                '%Y-%m-%d %H:%M:%S',    # 2025-06-19 10:38:00
            ]
            
            for fmt in formats:
                try:
                    dt = datetime.strptime(datetime_str, fmt)
                    return dt.isoformat()
                except ValueError:
                    continue
        
        # If no format matches, return as-is
        return datetime_str
        
    except Exception:
        return None


def calculate_duration_from_utterances(utterances: List[Dict]) -> float:
    """
    Calculate call duration from utterances.
    
    Args:
        utterances: List of utterance dictionaries
        
    Returns:
        Duration in seconds
    """
    if not utterances:
        return 0.0
    
    # Find the maximum timestamp
    max_timestamp = max(
        (u.get('timestamp', 0) for u in utterances if u.get('timestamp') is not None),
        default=0.0
    )
    
    return max_timestamp


def generate_call_id(file_path: str) -> str:
    """
    Generate a unique call ID from file path.
    
    Args:
        file_path: File path
        
    Returns:
        Generated call ID
    """
    if not file_path:
        return f"call_{hash(str(datetime.now()))}"
    
    # Use filename without extension
    filename = os.path.basename(file_path)
    name_without_ext = os.path.splitext(filename)[0]
    
    return name_without_ext or f"call_{hash(file_path)}"


def create_empty_call_record(file_path: str = "") -> Dict:
    """
    Create an empty call record for error cases.
    
    Args:
        file_path: File path for ID generation
        
    Returns:
        Empty call record dictionary
    """
    return {
        'call_id': generate_call_id(file_path),
        'a_number': None,
        'b_number': None,
        'start_time': None,
        'duration_seconds': 0.0,
        'transcript_text': '',
        'utterances': []
    }


def load_multiple_files(directory_path: str) -> List[Dict]:
    """
    Load multiple transcript files from a directory.
    
    Args:
        directory_path: Path to directory containing transcript files
        
    Returns:
        List of call record dictionaries
    """
    call_records = []
    
    if not os.path.exists(directory_path):
        print(f"Directory not found: {directory_path}")
        return call_records
    
    # Get all text files in directory
    text_files = []
    for filename in os.listdir(directory_path):
        if filename.endswith(('.txt', '.transcript')):
            text_files.append(os.path.join(directory_path, filename))
    
    # Load each file
    for file_path in text_files:
        # Check if it's the main data file with multiple calls
        if 'Data_for_AI_Assignment' in filename:
            # Parse the large data file with multiple calls
            records = parse_multi_call_file(file_path)
            call_records.extend(records)
        else:
            # Load individual call file
            call_record = load_transcript_file(file_path)
            if call_record:
                call_records.append(call_record)
    
    return call_records


def parse_multi_call_file(file_path: str) -> List[Dict]:
    """
    Parse a file containing multiple call records separated by A#/B# patterns.
    
    Args:
        file_path: Path to the multi-call file
        
    Returns:
        List of call record dictionaries
    """
    call_records = []
    
    try:
        with open(file_path, 'r', encoding='utf-8') as file:
            content = file.read()
        
        # Split content into individual call blocks
        call_blocks = split_into_call_blocks(content)
        
        for i, block in enumerate(call_blocks):
            if block.strip():
                call_record = parse_transcript_content(block, f"{file_path}_call_{i+1}")
                if call_record and (call_record.get('a_number') or call_record.get('b_number')):
                    call_records.append(call_record)
    
    except Exception as e:
        print(f"Error parsing multi-call file {file_path}: {e}")
    
    return call_records


def split_into_call_blocks(content: str) -> List[str]:
    """
    Split content into individual call blocks based on A#/B# patterns.
    
    Args:
        content: Full file content
        
    Returns:
        List of call block strings
    """
    lines = content.split('\n')
    call_blocks = []
    current_block = []
    
    for line in lines:
        line = line.strip()
        if not line:
            continue
        
        # Check if this line starts a new call (A# pattern)
        if re.match(r'^A[#\-:]\s*\d', line) or re.match(r'^A\s+\d', line):
            # Save previous block if it has content
            if current_block:
                call_blocks.append('\n'.join(current_block))
                current_block = []
        
        current_block.append(line)
    
    # Add the last block
    if current_block:
        call_blocks.append('\n'.join(current_block))
    
    return call_blocks
