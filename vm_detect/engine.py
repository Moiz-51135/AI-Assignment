"""
Main engine for VM Traffic Detection System
Task 1: Rules-based VM Traffic Detection

This module orchestrates the detection process and produces CSV/JSONL outputs.
"""

import os
import csv
import json
from typing import List, Dict, Optional
from datetime import datetime
from .loader import load_multiple_files, load_transcript_file
from .rules import DetectionEngine
from .utils import (
    extract_specific_scam_keywords, extract_caller_message, extract_recipient_message,
    extract_company_names, extract_phone_numbers_from_text, extract_website_urls,
    extract_codes_and_pins, extract_country_code
)


class VMTrafficDetector:
    """
    Main class for VM traffic detection system.
    
    This class orchestrates the entire detection process:
    1. Load transcript files
    2. Apply detection rules
    3. Generate CSV and JSONL outputs
    """
    
    def __init__(self, custom_thresholds: Dict = None, debug: bool = False):
        """
        Initialize the VM traffic detector.
        
        Args:
            custom_thresholds: Custom threshold values for detection rules
            debug: Enable debug mode for verbose output
        """
        self.detection_engine = DetectionEngine(custom_thresholds)
        self.debug = debug
        self.call_records = []
        self.detection_results = []
    
    def load_data(self, input_path: str) -> int:
        """
        Load transcript data from file or directory.
        
        Args:
            input_path: Path to file or directory containing transcripts
            
        Returns:
            Number of call records loaded
        """
        self.call_records = []
        
        if os.path.isfile(input_path):
            # Load single file
            call_record = load_transcript_file(input_path)
            if call_record:
                self.call_records.append(call_record)
                if self.debug:
                    print(f"Loaded call record: {call_record['call_id']}")
        
        elif os.path.isdir(input_path):
            # Load multiple files from directory
            self.call_records = load_multiple_files(input_path)
            if self.debug:
                print(f"Loaded {len(self.call_records)} call records from directory")
        
        else:
            print(f"Error: Input path '{input_path}' not found")
            return 0
        
        return len(self.call_records)
    
    def run_detection(self, min_duration: float = 0.0) -> int:
        """
        Run detection on all loaded call records.
        
        Args:
            min_duration: Minimum call duration to process (seconds)
            
        Returns:
            Number of calls processed
        """
        self.detection_results = []
        processed_count = 0
        
        for call_record in self.call_records:
            # Skip calls shorter than minimum duration
            if call_record.get('duration_seconds', 0) < min_duration:
                if self.debug:
                    print(f"Skipping call {call_record['call_id']} - duration too short")
                continue
            
            # Apply detection rules
            is_flagged, reasons, score = self.detection_engine.apply_all_rules(call_record)
            
            # Extract detailed information
            transcript = call_record.get('transcript_text', '')
            utterances = call_record.get('utterances', [])
            
            # Extract specific scam keywords found
            scam_keywords_found = extract_specific_scam_keywords(transcript, self.detection_engine.SCAM_KEYWORDS)
            
            # Extract caller and recipient messages
            caller_message = extract_caller_message(utterances)
            recipient_message = extract_recipient_message(utterances)
            
            # Extract additional details
            company_names = extract_company_names(transcript)
            phone_numbers_in_text = extract_phone_numbers_from_text(transcript)
            website_urls = extract_website_urls(transcript)
            codes_and_pins = extract_codes_and_pins(transcript)
            
            # Extract country codes
            a_country = extract_country_code(call_record.get('a_number', ''))
            b_country = extract_country_code(call_record.get('b_number', ''))
            
            # Create detailed result record
            result = {
                'call_id': call_record['call_id'],
                'caller_number': call_record.get('a_number', ''),
                'recipient_number': call_record.get('b_number', ''),
                'caller_country_code': a_country or '',
                'recipient_country_code': b_country or '',
                'country_mismatch': a_country != b_country if a_country and b_country else False,
                'start_time': call_record.get('start_time', ''),
                'duration_seconds': call_record.get('duration_seconds', 0.0),
                'utterance_count': len(utterances),
                'flagged': is_flagged,
                'risk_score': score,
                'triggered_rules': ';'.join(reasons) if reasons else '',
                'scam_keywords_found': ';'.join(scam_keywords_found) if scam_keywords_found else '',
                'company_names_mentioned': ';'.join(company_names) if company_names else '',
                'phone_numbers_in_text': ';'.join(phone_numbers_in_text) if phone_numbers_in_text else '',
                'website_urls_mentioned': ';'.join(website_urls) if website_urls else '',
                'codes_pins_mentioned': ';'.join(codes_and_pins) if codes_and_pins else '',
                'caller_message': caller_message,
                'recipient_message': recipient_message,
                'full_transcript': transcript,
                'detection_timestamp': datetime.now().isoformat()
            }
            
            self.detection_results.append(result)
            processed_count += 1
            
            if self.debug and is_flagged:
                print(f"FLAGGED: {call_record['call_id']} - Reasons: {reasons} - Score: {score}")
        
        if self.debug:
            flagged_count = sum(1 for r in self.detection_results if r['flagged'])
            print(f"Detection complete: {processed_count} calls processed, {flagged_count} flagged")
        
        return processed_count
    
    def save_csv(self, output_path: str) -> bool:
        """
        Save detection results to CSV file.
        
        Args:
            output_path: Path to output CSV file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            # Ensure output directory exists
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            
            with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
                if not self.detection_results:
                    print("No detection results to save")
                    return False
                
                # Define detailed CSV columns
                fieldnames = [
                    'call_id', 'caller_number', 'recipient_number', 
                    'caller_country_code', 'recipient_country_code', 'country_mismatch',
                    'start_time', 'duration_seconds', 'utterance_count',
                    'flagged', 'risk_score', 'triggered_rules',
                    'scam_keywords_found', 'company_names_mentioned',
                    'phone_numbers_in_text', 'website_urls_mentioned', 'codes_pins_mentioned',
                    'caller_message', 'recipient_message', 'full_transcript',
                    'detection_timestamp'
                ]
                
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                writer.writeheader()
                
                # Write data rows
                for result in self.detection_results:
                    # Only include the specified columns for CSV
                    csv_row = {field: result.get(field, '') for field in fieldnames}
                    writer.writerow(csv_row)
            
            if self.debug:
                print(f"CSV saved to: {output_path}")
            
            return True
            
        except Exception as e:
            print(f"Error saving CSV: {e}")
            return False
    
    def save_jsonl(self, output_path: str) -> bool:
        """
        Save detection results to JSONL file with full metadata.
        
        Args:
            output_path: Path to output JSONL file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            # Ensure output directory exists
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            
            with open(output_path, 'w', encoding='utf-8') as jsonlfile:
                for result in self.detection_results:
                    json.dump(result, jsonlfile, ensure_ascii=False)
                    jsonlfile.write('\n')
            
            if self.debug:
                print(f"JSONL saved to: {output_path}")
            
            return True
            
        except Exception as e:
            print(f"Error saving JSONL: {e}")
            return False
    
    def get_summary_stats(self) -> Dict:
        """
        Get summary statistics of detection results.
        
        Returns:
            Dictionary containing summary statistics
        """
        if not self.detection_results:
            return {}
        
        total_calls = len(self.detection_results)
        flagged_calls = sum(1 for r in self.detection_results if r['flagged'])
        
        # Count by reason
        reason_counts = {}
        for result in self.detection_results:
            if result['triggered_rules']:
                for reason in result['triggered_rules'].split(';'):
                    reason = reason.strip()
                    if reason:
                        reason_counts[reason] = reason_counts.get(reason, 0) + 1
        
        # Score distribution
        score_distribution = {}
        for result in self.detection_results:
            score = result['risk_score']
            score_distribution[score] = score_distribution.get(score, 0) + 1
        
        # Duration statistics
        durations = [r['duration_seconds'] for r in self.detection_results if r['duration_seconds'] > 0]
        avg_duration = sum(durations) / len(durations) if durations else 0.0
        
        return {
            'total_calls': total_calls,
            'flagged_calls': flagged_calls,
            'flag_rate': flagged_calls / total_calls if total_calls > 0 else 0.0,
            'reason_counts': reason_counts,
            'score_distribution': score_distribution,
            'average_duration': avg_duration,
            'min_duration': min(durations) if durations else 0.0,
            'max_duration': max(durations) if durations else 0.0
        }
    
    def print_summary(self):
        """Print a summary of detection results."""
        stats = self.get_summary_stats()
        
        if not stats:
            print("No detection results available")
            return
        
        print("\n" + "="*50)
        print("VM TRAFFIC DETECTION SUMMARY")
        print("="*50)
        print(f"Total calls processed: {stats['total_calls']}")
        print(f"Flagged calls: {stats['flagged_calls']}")
        print(f"Flag rate: {stats['flag_rate']:.2%}")
        print(f"Average call duration: {stats['average_duration']:.1f} seconds")
        
        if stats['reason_counts']:
            print("\nFlag reasons:")
            for reason, count in sorted(stats['reason_counts'].items(), key=lambda x: x[1], reverse=True):
                print(f"  {reason}: {count}")
        
        if stats['score_distribution']:
            print("\nScore distribution:")
            for score, count in sorted(stats['score_distribution'].items()):
                print(f"  Score {score}: {count} calls")
        
        print("="*50)
    
    def get_flagged_calls(self) -> List[Dict]:
        """
        Get list of flagged call records.
        
        Returns:
            List of flagged call records
        """
        return [result for result in self.detection_results if result['flagged']]
    
    def get_high_risk_calls(self, min_score: int = 3) -> List[Dict]:
        """
        Get list of high-risk calls (high score).
        
        Args:
            min_score: Minimum score threshold for high-risk calls
            
        Returns:
            List of high-risk call records
        """
        return [result for result in self.detection_results if result['risk_score'] >= min_score]
