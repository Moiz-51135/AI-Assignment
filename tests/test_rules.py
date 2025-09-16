"""
Unit tests for VM Traffic Detection Rules
Task 1: Rules-based VM Traffic Detection
"""

import pytest
from vm_detect.rules import DetectionEngine
from vm_detect.utils import normalize_transcript


class TestDetectionRules:
    """Test cases for detection rules."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.engine = DetectionEngine()
    
    def test_short_call_rule(self):
        """Test short call detection."""
        # Test short call
        short_call = {
            'duration_seconds': 3.0,
            'transcript_text': 'Hello, this is a short call.'
        }
        assert self.engine.rule_short_call(short_call) == True
        
        # Test normal call
        normal_call = {
            'duration_seconds': 30.0,
            'transcript_text': 'Hello, this is a normal call.'
        }
        assert self.engine.rule_short_call(normal_call) == False
    
    def test_numeric_heavy_rule(self):
        """Test numeric heavy detection."""
        # Test numeric heavy transcript
        numeric_heavy = {
            'transcript_text': '1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20'
        }
        assert self.engine.rule_numeric_heavy(numeric_heavy) == True
        
        # Test normal transcript
        normal_transcript = {
            'transcript_text': 'Hello, how are you today? I hope you are doing well.'
        }
        assert self.engine.rule_numeric_heavy(normal_transcript) == False
    
    def test_scam_keywords_rule(self):
        """Test scam keyword detection."""
        # Test with scam keywords
        scam_call = {
            'transcript_text': 'Hello, I am calling about your account. Please verify your PIN number immediately.'
        }
        assert self.engine.rule_known_scam_keywords(scam_call) == True
        
        # Test without scam keywords
        normal_call = {
            'transcript_text': 'Hello, I am calling about your appointment tomorrow.'
        }
        assert self.engine.rule_known_scam_keywords(normal_call) == False
    
    def test_repetitive_prompts_rule(self):
        """Test repetitive prompts detection."""
        # Test repetitive utterances
        repetitive_call = {
            'utterances': [
                {'text': 'Hello'},
                {'text': 'Hello'},
                {'text': 'Hello'},
                {'text': 'How are you?'}
            ]
        }
        assert self.engine.rule_repetitive_prompts(repetitive_call) == True
        
        # Test non-repetitive utterances
        normal_call = {
            'utterances': [
                {'text': 'Hello'},
                {'text': 'How are you?'},
                {'text': 'I am fine'},
                {'text': 'Thank you'}
            ]
        }
        assert self.engine.rule_repetitive_prompts(normal_call) == False
    
    def test_voicemail_system_rule(self):
        """Test voicemail system detection."""
        # Test voicemail system
        voicemail_call = {
            'transcript_text': 'You have reached the voicemail system. Please enter your password.'
        }
        assert self.engine.rule_voicemail_system(voicemail_call) == True
        
        # Test normal call
        normal_call = {
            'transcript_text': 'Hello, this is a normal conversation.'
        }
        assert self.engine.rule_voicemail_system(normal_call) == False
    
    def test_press_instructions_rule(self):
        """Test press instructions detection."""
        # Test with press instructions
        press_call = {
            'transcript_text': 'For English, press 1. For Spanish, press 2.'
        }
        assert self.engine.rule_press_instructions(press_call) == True
        
        # Test without press instructions
        normal_call = {
            'transcript_text': 'Hello, how can I help you today?'
        }
        assert self.engine.rule_press_instructions(normal_call) == False
    
    def test_investment_scam_rule(self):
        """Test investment scam detection."""
        # Test investment scam
        investment_call = {
            'transcript_text': 'Hello, I am calling about an investment opportunity. You can earn money with our trading platform.'
        }
        assert self.engine.rule_investment_scam(investment_call) == True
        
        # Test normal call
        normal_call = {
            'transcript_text': 'Hello, I am calling about your appointment.'
        }
        assert self.engine.rule_investment_scam(normal_call) == False
    
    def test_health_center_scam_rule(self):
        """Test health center scam detection."""
        # Test health center scam
        health_call = {
            'transcript_text': 'Hello, this is the International Health Center. You left a request for our product.'
        }
        assert self.engine.rule_health_center_scam(health_call) == True
        
        # Test normal call
        normal_call = {
            'transcript_text': 'Hello, I am calling about your appointment.'
        }
        assert self.engine.rule_health_center_scam(normal_call) == False
    
    def test_whatsapp_verification_rule(self):
        """Test WhatsApp verification detection."""
        # Test WhatsApp verification
        whatsapp_call = {
            'transcript_text': 'Hello, this is your WhatsApp verification code. Please enter the code.'
        }
        assert self.engine.rule_whatsapp_verification(whatsapp_call) == True
        
        # Test normal call
        normal_call = {
            'transcript_text': 'Hello, I am calling about your appointment.'
        }
        assert self.engine.rule_whatsapp_verification(normal_call) == False
    
    def test_cryptocurrency_mention_rule(self):
        """Test cryptocurrency mention detection."""
        # Test cryptocurrency mention
        crypto_call = {
            'transcript_text': 'Hello, I am calling about Bitcoin investment opportunities.'
        }
        assert self.engine.rule_cryptocurrency_mention(crypto_call) == True
        
        # Test normal call
        normal_call = {
            'transcript_text': 'Hello, I am calling about your appointment.'
        }
        assert self.engine.rule_cryptocurrency_mention(normal_call) == False
    
    def test_apply_all_rules(self):
        """Test applying all rules together."""
        # Test call that should trigger multiple rules
        suspicious_call = {
            'call_id': 'test_call_1',
            'a_number': '1234567890',
            'b_number': '9876543210',
            'duration_seconds': 3.0,
            'transcript_text': 'Hello, I am calling about your account. Please verify your PIN number immediately. Press 1 to continue.',
            'utterances': [
                {'text': 'Hello'},
                {'text': 'Hello'},
                {'text': 'Hello'},
                {'text': 'How are you?'}
            ]
        }
        
        is_flagged, reasons, score = self.engine.apply_all_rules(suspicious_call)
        
        assert is_flagged == True
        assert len(reasons) > 0
        assert score > 0
        assert 'short_call' in reasons
        assert 'scam_keyword' in reasons
        assert 'press_instructions' in reasons
    
    def test_rule_descriptions(self):
        """Test rule descriptions."""
        descriptions = self.engine.get_rule_descriptions()
        
        assert isinstance(descriptions, dict)
        assert len(descriptions) > 0
        assert 'short_call' in descriptions
        assert 'scam_keyword' in descriptions
    
    def test_thresholds(self):
        """Test threshold configuration."""
        thresholds = self.engine.get_thresholds()
        
        assert isinstance(thresholds, dict)
        assert 'SHORT_CALL_THRESHOLD' in thresholds
        assert 'NUMERIC_RATIO_THRESHOLD' in thresholds
        assert thresholds['SHORT_CALL_THRESHOLD'] == 6.0
        assert thresholds['NUMERIC_RATIO_THRESHOLD'] == 0.20


if __name__ == '__main__':
    pytest.main([__file__])
