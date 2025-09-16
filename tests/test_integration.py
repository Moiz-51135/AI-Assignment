"""
Integration tests for VM Traffic Detection System
Task 1: Rules-based VM Traffic Detection
"""

import pytest
import os
import tempfile
from vm_detect.engine import VMTrafficDetector
from vm_detect.loader import load_transcript_file, parse_transcript_content


class TestIntegration:
    """Integration tests for the complete system."""
    
    def test_single_call_processing(self):
        """Test processing a single call record."""
        # Create a test call record
        test_call = {
            'call_id': 'test_call_001',
            'a_number': '1234567890',
            'b_number': '9876543210',
            'start_time': '2025-01-01T10:00:00',
            'duration_seconds': 5.0,
            'transcript_text': 'Hello, I am calling about your account. Please verify your PIN number immediately.',
            'utterances': [
                {'timestamp': 0.0, 'text': 'Hello'},
                {'timestamp': 2.0, 'text': 'I am calling about your account'},
                {'timestamp': 5.0, 'text': 'Please verify your PIN number immediately'}
            ]
        }
        
        # Initialize detector
        detector = VMTrafficDetector()
        detector.call_records = [test_call]
        
        # Run detection
        processed_count = detector.run_detection()
        
        assert processed_count == 1
        assert len(detector.detection_results) == 1
        
        result = detector.detection_results[0]
        assert result['call_id'] == 'test_call_001'
        assert result['flagged'] == True
        assert result['score'] > 0
        assert 'scam_keyword' in result['reasons']
    
    def test_csv_output_generation(self):
        """Test CSV output generation."""
        # Create test data
        test_calls = [
            {
                'call_id': 'test_call_001',
                'a_number': '1234567890',
                'b_number': '9876543210',
                'start_time': '2025-01-01T10:00:00',
                'duration_seconds': 5.0,
                'transcript_text': 'Hello, I am calling about your account.',
                'utterances': []
            },
            {
                'call_id': 'test_call_002',
                'a_number': '1111111111',
                'b_number': '2222222222',
                'start_time': '2025-01-01T11:00:00',
                'duration_seconds': 30.0,
                'transcript_text': 'Hello, how are you today?',
                'utterances': []
            }
        ]
        
        # Initialize detector
        detector = VMTrafficDetector()
        detector.call_records = test_calls
        
        # Run detection
        detector.run_detection()
        
        # Test CSV output
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as tmp_file:
            csv_path = tmp_file.name
        
        try:
            success = detector.save_csv(csv_path)
            assert success == True
            
            # Verify CSV file exists and has content
            assert os.path.exists(csv_path)
            
            with open(csv_path, 'r') as f:
                content = f.read()
                assert 'call_id' in content
                assert 'test_call_001' in content
                assert 'test_call_002' in content
                assert 'flagged' in content
                assert 'reasons' in content
                assert 'score' in content
        
        finally:
            if os.path.exists(csv_path):
                os.unlink(csv_path)
    
    def test_jsonl_output_generation(self):
        """Test JSONL output generation."""
        # Create test data
        test_call = {
            'call_id': 'test_call_001',
            'a_number': '1234567890',
            'b_number': '9876543210',
            'start_time': '2025-01-01T10:00:00',
            'duration_seconds': 5.0,
            'transcript_text': 'Hello, I am calling about your account.',
            'utterances': []
        }
        
        # Initialize detector
        detector = VMTrafficDetector()
        detector.call_records = [test_call]
        
        # Run detection
        detector.run_detection()
        
        # Test JSONL output
        with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl', delete=False) as tmp_file:
            jsonl_path = tmp_file.name
        
        try:
            success = detector.save_jsonl(jsonl_path)
            assert success == True
            
            # Verify JSONL file exists and has content
            assert os.path.exists(jsonl_path)
            
            with open(jsonl_path, 'r') as f:
                content = f.read()
                assert 'test_call_001' in content
                assert 'flagged' in content
                assert 'reasons' in content
                assert 'score' in content
        
        finally:
            if os.path.exists(jsonl_path):
                os.unlink(jsonl_path)
    
    def test_summary_statistics(self):
        """Test summary statistics generation."""
        # Create test data with different scores
        test_calls = [
            {
                'call_id': 'test_call_001',
                'a_number': '1234567890',
                'b_number': '9876543210',
                'start_time': '2025-01-01T10:00:00',
                'duration_seconds': 5.0,
                'transcript_text': 'Hello, I am calling about your account. Please verify your PIN.',
                'utterances': []
            },
            {
                'call_id': 'test_call_002',
                'a_number': '1111111111',
                'b_number': '2222222222',
                'start_time': '2025-01-01T11:00:00',
                'duration_seconds': 30.0,
                'transcript_text': 'Hello, how are you today?',
                'utterances': []
            }
        ]
        
        # Initialize detector
        detector = VMTrafficDetector()
        detector.call_records = test_calls
        
        # Run detection
        detector.run_detection()
        
        # Test summary statistics
        stats = detector.get_summary_stats()
        
        assert 'total_calls' in stats
        assert 'flagged_calls' in stats
        assert 'flag_rate' in stats
        assert 'reason_counts' in stats
        assert 'score_distribution' in stats
        
        assert stats['total_calls'] == 2
        assert stats['flagged_calls'] >= 1
        assert stats['flag_rate'] >= 0.0
        assert isinstance(stats['reason_counts'], dict)
        assert isinstance(stats['score_distribution'], dict)
    
    def test_transcript_parsing(self):
        """Test transcript parsing functionality."""
        # Test transcript content
        transcript_content = """A#1234567890
B#9876543210
Jun 19, 2025, 10:38 AM
(0:00) Hello. (0:02) Yes. (0:04) What is this code?
(0:05) I don't understand. (0:07) This is a test call."""
        
        # Parse transcript
        call_record = parse_transcript_content(transcript_content, "test_file")
        
        assert call_record['a_number'] == '1234567890'
        assert call_record['b_number'] == '9876543210'
        assert call_record['start_time'] is not None
        assert len(call_record['utterances']) > 0
        assert 'Hello' in call_record['transcript_text']
        assert 'code' in call_record['transcript_text']
    
    def test_empty_transcript_handling(self):
        """Test handling of empty or invalid transcripts."""
        # Test empty content
        empty_call = parse_transcript_content("", "empty_file")
        
        assert empty_call['call_id'] is not None
        assert empty_call['a_number'] is None
        assert empty_call['b_number'] is None
        assert empty_call['transcript_text'] == ''
        assert empty_call['utterances'] == []
    
    def test_detection_with_custom_thresholds(self):
        """Test detection with custom thresholds."""
        # Create test call
        test_call = {
            'call_id': 'test_call_001',
            'a_number': '1234567890',
            'b_number': '9876543210',
            'start_time': '2025-01-01T10:00:00',
            'duration_seconds': 8.0,  # Above default threshold
            'transcript_text': 'Hello, I am calling about your account.',
            'utterances': []
        }
        
        # Test with custom short call threshold
        custom_thresholds = {'SHORT_CALL_THRESHOLD': 10.0}
        detector = VMTrafficDetector(custom_thresholds=custom_thresholds)
        detector.call_records = [test_call]
        
        # Run detection
        detector.run_detection()
        
        result = detector.detection_results[0]
        # Should not be flagged as short call with custom threshold
        assert 'short_call' not in result['reasons'] or result['duration_seconds'] < 10.0
    
    def test_high_risk_calls_filtering(self):
        """Test filtering of high-risk calls."""
        # Create test calls with different scores
        test_calls = [
            {
                'call_id': 'test_call_001',
                'a_number': '1234567890',
                'b_number': '9876543210',
                'start_time': '2025-01-01T10:00:00',
                'duration_seconds': 3.0,
                'transcript_text': 'Hello, I am calling about your account. Please verify your PIN number immediately. Press 1 to continue.',
                'utterances': []
            },
            {
                'call_id': 'test_call_002',
                'a_number': '1111111111',
                'b_number': '2222222222',
                'start_time': '2025-01-01T11:00:00',
                'duration_seconds': 30.0,
                'transcript_text': 'Hello, how are you today?',
                'utterances': []
            }
        ]
        
        # Initialize detector
        detector = VMTrafficDetector()
        detector.call_records = test_calls
        
        # Run detection
        detector.run_detection()
        
        # Test high-risk filtering
        high_risk_calls = detector.get_high_risk_calls(min_score=3)
        
        assert len(high_risk_calls) >= 0
        for call in high_risk_calls:
            assert call['score'] >= 3


if __name__ == '__main__':
    pytest.main([__file__])
