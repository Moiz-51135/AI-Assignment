"""
Command-line interface for VM Traffic Detection System
Task 1: Rules-based VM Traffic Detection

This module provides a CLI for running VM traffic detection.
"""

import argparse
import sys
import os
from typing import Dict
from .engine import VMTrafficDetector


def create_parser() -> argparse.ArgumentParser:
    """
    Create command-line argument parser.
    
    Returns:
        Configured ArgumentParser instance
    """
    parser = argparse.ArgumentParser(
        description="VM Traffic Detection System - Task 1: Rules-based Detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run detection on sample data directory
  python -m vm_detect.cli sample_data/ --out results/flags.csv
  
  # Run with custom minimum duration and debug output
  python -m vm_detect.cli sample_data/ --out results/flags.csv --min-duration 5 --debug
  
  # Generate both CSV and JSONL outputs
  python -m vm_detect.cli sample_data/ --out results/flags.csv --jsonl results/full_results.jsonl
        """
    )
    
    # Required arguments
    parser.add_argument(
        'input_dir',
        help='Input directory or file containing transcript files'
    )
    
    parser.add_argument(
        '--out-csv', '--out',
        dest='output_csv',
        required=True,
        help='Output CSV file path for detection results'
    )
    
    # Optional arguments
    parser.add_argument(
        '--jsonl',
        help='Output JSONL file path for full metadata (optional)'
    )
    
    parser.add_argument(
        '--min-duration',
        type=float,
        default=0.0,
        help='Minimum call duration to process (seconds, default: 0.0)'
    )
    
    parser.add_argument(
        '--debug',
        action='store_true',
        help='Enable debug mode for verbose output'
    )
    
    # Custom thresholds
    parser.add_argument(
        '--short-call-threshold',
        type=float,
        help='Short call threshold in seconds (default: 6.0)'
    )
    
    parser.add_argument(
        '--numeric-ratio-threshold',
        type=float,
        help='Numeric ratio threshold (default: 0.20)'
    )
    
    parser.add_argument(
        '--repetitive-count-threshold',
        type=int,
        help='Repetitive count threshold (default: 3)'
    )
    
    parser.add_argument(
        '--digit-sequence-min-length',
        type=int,
        help='Minimum digit sequence length (default: 6)'
    )
    
    parser.add_argument(
        '--asr-ratio-threshold',
        type=float,
        help='ASR ratio threshold (default: 0.6)'
    )
    
    parser.add_argument(
        '--long-utterance-threshold',
        type=float,
        help='Long utterance threshold in seconds (default: 20.0)'
    )
    
    return parser


def parse_custom_thresholds(args) -> Dict:
    """
    Parse custom threshold arguments.
    
    Args:
        args: Parsed command-line arguments
        
    Returns:
        Dictionary of custom thresholds
    """
    thresholds = {}
    
    if args.short_call_threshold is not None:
        thresholds['SHORT_CALL_THRESHOLD'] = args.short_call_threshold
    
    if args.numeric_ratio_threshold is not None:
        thresholds['NUMERIC_RATIO_THRESHOLD'] = args.numeric_ratio_threshold
    
    if args.repetitive_count_threshold is not None:
        thresholds['REPETITIVE_COUNT_THRESHOLD'] = args.repetitive_count_threshold
    
    if args.digit_sequence_min_length is not None:
        thresholds['DIGIT_SEQUENCE_MIN_LENGTH'] = args.digit_sequence_min_length
    
    if args.asr_ratio_threshold is not None:
        thresholds['ASR_RATIO_THRESHOLD'] = args.asr_ratio_threshold
    
    if args.long_utterance_threshold is not None:
        thresholds['LONG_UTTERANCE_THRESHOLD'] = args.long_utterance_threshold
    
    return thresholds


def validate_input_path(input_path: str) -> bool:
    """
    Validate that input path exists.
    
    Args:
        input_path: Path to validate
        
    Returns:
        True if path is valid, False otherwise
    """
    if not os.path.exists(input_path):
        print(f"Error: Input path '{input_path}' does not exist")
        return False
    
    if os.path.isfile(input_path):
        # Check if it's a text file
        if not input_path.endswith(('.txt', '.transcript')):
            print(f"Warning: File '{input_path}' may not be a transcript file")
    
    return True


def main():
    """Main CLI entry point."""
    parser = create_parser()
    args = parser.parse_args()
    
    # Validate input path
    if not validate_input_path(args.input_dir):
        sys.exit(1)
    
    # Parse custom thresholds
    custom_thresholds = parse_custom_thresholds(args)
    
    # Initialize detector
    detector = VMTrafficDetector(
        custom_thresholds=custom_thresholds,
        debug=args.debug
    )
    
    if args.debug:
        print("VM Traffic Detection System - Debug Mode")
        print(f"Input: {args.input_dir}")
        print(f"Output CSV: {args.output_csv}")
        if args.jsonl:
            print(f"Output JSONL: {args.jsonl}")
        print(f"Min duration: {args.min_duration} seconds")
        if custom_thresholds:
            print(f"Custom thresholds: {custom_thresholds}")
        print("-" * 50)
    
    try:
        # Load data
        print("Loading transcript data...")
        loaded_count = detector.load_data(args.input_dir)
        
        if loaded_count == 0:
            print("No transcript files found or loaded")
            sys.exit(1)
        
        print(f"Loaded {loaded_count} call records")
        
        # Run detection
        print("Running detection rules...")
        processed_count = detector.run_detection(min_duration=args.min_duration)
        
        if processed_count == 0:
            print("No calls met the minimum duration requirement")
            sys.exit(1)
        
        print(f"Processed {processed_count} calls")
        
        # Save results
        print("Saving results...")
        
        # Save CSV
        csv_success = detector.save_csv(args.output_csv)
        if not csv_success:
            print("Error: Failed to save CSV file")
            sys.exit(1)
        
        # Save JSONL if requested
        if args.jsonl:
            jsonl_success = detector.save_jsonl(args.jsonl)
            if not jsonl_success:
                print("Warning: Failed to save JSONL file")
        
        # Print summary
        detector.print_summary()
        
        # Print file locations
        print(f"\nResults saved to:")
        print(f"  CSV: {os.path.abspath(args.output_csv)}")
        if args.jsonl:
            print(f"  JSONL: {os.path.abspath(args.jsonl)}")
        
        print("\nDetection completed successfully!")
        
    except KeyboardInterrupt:
        print("\nDetection interrupted by user")
        sys.exit(1)
    
    except Exception as e:
        print(f"Error during detection: {e}")
        if args.debug:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
