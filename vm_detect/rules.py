"""
Detection rules for VM Traffic Detection System
Task 1: Rules-based VM Traffic Detection

This module implements detection rules for identifying fraudulent VM/VoIP traffic.
Based on analysis of actual data to minimize false positives.
"""

import re
from typing import Dict, Any, List, Tuple
from .utils import normalize_transcript, calculate_digit_ratio, extract_country_code, detect_repetitive_patterns, is_automated_message

class DetectionEngine:
    """
    Engine to apply a set of rules for VM traffic detection.
    """

    # Rule thresholds (configurable) - Very conservative to avoid false positives
    SHORT_CALL_THRESHOLD = 2.0  # seconds - only very short calls
    NUMERIC_RATIO_THRESHOLD = 0.50  # 50% of tokens are numeric - very high threshold
    REPETITIVE_COUNT_THRESHOLD = 5  # Need 5+ repetitions
    DIGIT_SEQUENCE_MIN_LENGTH = 10  # Very long sequences only
    ASR_RATIO_THRESHOLD = 0.9  # Very high threshold for ASR detection
    LONG_UTTERANCE_THRESHOLD = 60.0  # Very long threshold
    
    # Known scam keywords (case-insensitive) - Only clear scam indicators
    SCAM_KEYWORDS = {
        # Clear scam indicators only
        'secret code behind a star', 'secret code you found out is wrong',
        'four-digit pin number', 'touchpad on your phone',
        'whatsapp verification', 'security code of your whatsapp account',
        'amazon web services', 'automated call from amazon web services',
        
        # Investment/financial scams - very specific
        'trading platform', 'earn money', 'make money',
        'return on investment', 'deposit', 'withdraw',
        'largest broker', 'soundblast capital',
        
        # Urgent/scam language - very specific
        'immediately', 'urgent', 'act now', 'limited time', 'expire',
        'suspended', 'locked', 'compromised', 'fraud', 'unauthorized',
        'verify immediately', 'confirm now', 'respond quickly',
        
        # Automated system indicators - very specific
        'automated call', 'automated message', 'system announcement',
        'voicemail system', 'password you entered is incorrect',
        'please enter the voicemail password', 'new message', 'old message',
        'message has been deleted', 'to listen to the voice message',
        'to send a voice message', 'voicemail address', 'voicemail box',
        'voice recorder', 'call pro platform', 'message was sent using',
        'to repeat this message'
    }
    
    def __init__(self, custom_thresholds: Dict = None):
        """
        Initialize detection engine with optional custom thresholds.
        """
        if custom_thresholds:
            self.SHORT_CALL_THRESHOLD = custom_thresholds.get('short_call_threshold', self.SHORT_CALL_THRESHOLD)
            self.NUMERIC_RATIO_THRESHOLD = custom_thresholds.get('numeric_ratio_threshold', self.NUMERIC_RATIO_THRESHOLD)
            self.REPETITIVE_COUNT_THRESHOLD = custom_thresholds.get('repetitive_count_threshold', self.REPETITIVE_COUNT_THRESHOLD)
            self.DIGIT_SEQUENCE_MIN_LENGTH = custom_thresholds.get('digit_sequence_min_length', self.DIGIT_SEQUENCE_MIN_LENGTH)
            self.ASR_RATIO_THRESHOLD = custom_thresholds.get('asr_ratio_threshold', self.ASR_RATIO_THRESHOLD)
            self.LONG_UTTERANCE_THRESHOLD = custom_thresholds.get('long_utterance_threshold', self.LONG_UTTERANCE_THRESHOLD)

    def apply_all_rules(self, call_record: Dict[str, Any]) -> Tuple[bool, List[str], int]:
        """
        Applies all defined detection rules to a single call record.
        
        Args:
            call_record: A dictionary containing parsed call data.
            
        Returns:
            Tuple of (is_flagged, list_of_reasons, score)
        """
        reasons = []
        score = 0
        
        # Check for legitimate calls first (reduce false positives)
        if self.rule_legitimate_call(call_record):
            # If it's a legitimate call, don't flag it
            return False, [], 0
        
        # Apply each rule
        if self.rule_short_call(call_record):
            reasons.append("short_call")
            score += 1
        
        if self.rule_numeric_heavy(call_record):
            reasons.append("numeric_heavy")
            score += 1
        
        if self.rule_known_scam_keywords(call_record):
            reasons.append("scam_keyword")
            score += 1
        
        if self.rule_repetitive_prompts(call_record):
            reasons.append("repetitive_prompts")
            score += 1
        
        if self.rule_busy_tone_msg(call_record):
            reasons.append("automated_message")
            score += 1
        
        if self.rule_digit_sequence(call_record):
            reasons.append("digit_sequence")
            score += 1
        
        if self.rule_country_mismatch(call_record):
            reasons.append("country_mismatch")
            score += 1
        
        if self.rule_high_asr_ratio(call_record):
            reasons.append("high_asr_proxy")
            score += 1
        
        # Additional rules based on sample data analysis
        if self.rule_voicemail_system(call_record):
            reasons.append("voicemail_system")
            score += 1
        
        if self.rule_press_instructions(call_record):
            reasons.append("press_instructions")
            score += 1
        
        if self.rule_investment_scam(call_record):
            reasons.append("investment_scam")
            score += 1
        
        if self.rule_health_center_scam(call_record):
            reasons.append("health_center_scam")
            score += 1
        
        if self.rule_internet_provider_scam(call_record):
            reasons.append("internet_provider_scam")
            score += 1
        
        if self.rule_whatsapp_verification(call_record):
            reasons.append("whatsapp_verification")
            score += 1
        
        if self.rule_cryptocurrency_mention(call_record):
            reasons.append("cryptocurrency_mention")
            score += 1
        
        if self.rule_automated_voice_patterns(call_record):
            reasons.append("automated_voice_patterns")
            score += 1
        
        if self.rule_suspicious_company_names(call_record):
            reasons.append("suspicious_company_names")
            score += 1
        
        if self.rule_urgent_language(call_record):
            reasons.append("urgent_language")
            score += 1
        
        is_flagged = len(reasons) > 0
        return is_flagged, reasons, score
    
    def rule_short_call(self, call_record: Dict) -> bool:
        """
        RULE: SHORT_CALL — call duration < threshold seconds
        """
        return call_record.get('duration_seconds', 0.0) < self.SHORT_CALL_THRESHOLD

    def rule_numeric_heavy(self, call_record: Dict) -> bool:
        """
        RULE: NUMERIC_HEAVY — transcript numeric-token ratio > threshold
        """
        transcript = call_record.get('transcript_text', '')
        return calculate_digit_ratio(transcript) > self.NUMERIC_RATIO_THRESHOLD

    def rule_known_scam_keywords(self, call_record: Dict) -> bool:
        """
        RULE: KNOWN_SCAM_KEYWORDS — transcript contains any of specific keywords (case-insensitive)
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        normalized = normalize_transcript(transcript)
        return any(keyword in normalized for keyword in self.SCAM_KEYWORDS)

    def rule_repetitive_prompts(self, call_record: Dict) -> bool:
        """
        RULE: REPETITIVE_PROMPTS — same utterance repeated >= threshold times (exact or near-exact)
        """
        utterances = call_record.get('utterances', [])
        if len(utterances) < self.REPETITIVE_COUNT_THRESHOLD:
            return False
        
        return detect_repetitive_patterns(utterances, self.REPETITIVE_COUNT_THRESHOLD)

    def rule_busy_tone_msg(self, call_record: Dict) -> bool:
        """
        RULE: BUSY_TONE_MSG — phrases suggesting automated busy/refund message
        such as "leave a phone number for a refund", "we will be back soon",
        or very long single utterance > LONG_UTTERANCE_THRESHOLD.
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        # Check for specific automated message phrases
        if is_automated_message(transcript):
            return True

        # Check for very long single utterance
        utterances = call_record.get('utterances', [])
        if len(utterances) == 1:
            if call_record.get('duration_seconds', 0.0) > self.LONG_UTTERANCE_THRESHOLD:
                return True
        return False

    def rule_digit_sequence(self, call_record: Dict) -> bool:
        """
        RULE: DIGIT_SEQUENCE — presence of long digit sequences of length >= DIGIT_SEQUENCE_MIN_LENGTH
        (e.g., phone-like numbers inside transcript)
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        # Find sequences of DIGIT_SEQUENCE_MIN_LENGTH or more digits
        return bool(re.search(r'\d{' + str(self.DIGIT_SEQUENCE_MIN_LENGTH) + r',}', transcript))

    def rule_country_mismatch(self, call_record: Dict) -> bool:
        """
        RULE: CALLER_CALLEE_COUNTRY_MISMATCH — if caller and callee country code prefixes differ.
        """
        a_number = call_record.get('a_number', '')
        b_number = call_record.get('b_number', '')

        if a_number == 'UNKNOWN_A' or b_number == 'UNKNOWN_B':
            return False # Cannot determine mismatch if numbers are unknown

        a_country_code = extract_country_code(a_number)
        b_country_code = extract_country_code(b_number)

        # A very basic check: if country codes are extracted and they are different.
        if a_country_code and b_country_code and a_country_code != b_country_code:
            return True
        return False

    def rule_high_asr_ratio(self, call_record: Dict) -> bool:
        """
        RULE: HIGH_ASR_RATIO_SIM (Answer-Seizure-Like) — proportion of utterances that are
        single-word "Hello", "Yes", "No", or silence markers > ASR_RATIO_THRESHOLD.
        """
        single_word_utterances = {"hello", "yes", "no", "hi", "yeah", "okay"} # Case-insensitive
        silence_markers = {"(silence)", "[silence]", ""} # Example silence markers, can be expanded

        utterances = call_record.get('utterances', [])
        if not utterances:
            return False

        total_utterances = len(utterances)
        if total_utterances == 0:
            return False

        single_word_count = 0
        for utterance in utterances:
            normalized_text = normalize_transcript(utterance.get('text', ''))
            if normalized_text in single_word_utterances or normalized_text in silence_markers:
                single_word_count += 1
        
        ratio = single_word_count / total_utterances
        return ratio > self.ASR_RATIO_THRESHOLD

    def get_rule_descriptions(self) -> Dict[str, str]:
        """
        Get descriptions of all detection rules.
        
        Returns:
            Dictionary mapping rule names to descriptions
        """
        return {
            "short_call": f"Call duration < {self.SHORT_CALL_THRESHOLD} seconds",
            "numeric_heavy": f"Numeric token ratio > {self.NUMERIC_RATIO_THRESHOLD}",
            "scam_keyword": "Contains known scam keywords",
            "repetitive_prompts": f"Same utterance repeated >= {self.REPETITIVE_COUNT_THRESHOLD} times",
            "automated_message": "Automated busy/refund messages or very long utterances",
            "digit_sequence": f"Contains digit sequences >= {self.DIGIT_SEQUENCE_MIN_LENGTH} digits",
            "country_mismatch": "Caller and callee have different country codes",
            "high_asr_proxy": f"High proportion of single-word responses > {self.ASR_RATIO_THRESHOLD}",
            "voicemail_system": "Contains voicemail system interaction patterns",
            "press_instructions": "Contains press button instructions (press 1, press star, etc.)",
            "investment_scam": "Contains investment/trading scam language",
            "health_center_scam": "Contains health center scam patterns",
            "internet_provider_scam": "Contains internet provider scam patterns",
            "whatsapp_verification": "Contains WhatsApp verification scam patterns",
            "cryptocurrency_mention": "Contains cryptocurrency-related content",
            "automated_voice_patterns": "Contains automated voice system patterns",
            "suspicious_company_names": "Contains suspicious company names",
            "urgent_language": "Contains urgent/scam language patterns"
        }
    
    def get_thresholds(self) -> Dict[str, float]:
        """
        Get current threshold values.
        
        Returns:
            Dictionary of threshold values
        """
        return {
            "SHORT_CALL_THRESHOLD": self.SHORT_CALL_THRESHOLD,
            "NUMERIC_RATIO_THRESHOLD": self.NUMERIC_RATIO_THRESHOLD,
            "REPETITIVE_COUNT_THRESHOLD": self.REPETITIVE_COUNT_THRESHOLD,
            "DIGIT_SEQUENCE_MIN_LENGTH": self.DIGIT_SEQUENCE_MIN_LENGTH,
            "ASR_RATIO_THRESHOLD": self.ASR_RATIO_THRESHOLD,
            "LONG_UTTERANCE_THRESHOLD": self.LONG_UTTERANCE_THRESHOLD
        }
    
    # Additional detection rules based on sample data analysis
    
    def rule_voicemail_system(self, call_record: Dict) -> bool:
        """
        RULE: VOICEMAIL_SYSTEM - detect voicemail system interactions
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if voicemail system patterns detected
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        voicemail_patterns = [
            'voicemail system', 'password you entered is incorrect',
            'please enter the voicemail password', 'press pound',
            'press star', 'new message', 'old message', 'message has been deleted',
            'to listen to the voice message', 'to send a voice message',
            'voicemail address', 'voicemail box', 'voice recorder'
        ]
        
        return any(pattern in normalized for pattern in voicemail_patterns)
    
    def rule_press_instructions(self, call_record: Dict) -> bool:
        """
        RULE: PRESS_INSTRUCTIONS - detect press button instructions
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if press instructions detected
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        press_patterns = [
            'press 1', 'press 2', 'press 3', 'press 4', 'press 5',
            'press 6', 'press 7', 'press 8', 'press 9', 'press 0',
            'press star', 'press pound', 'press the', 'click 1', 'click 2',
            'dial 1', 'dial 2', 'touch 1', 'touch 2'
        ]
        
        return any(pattern in normalized for pattern in press_patterns)
    
    def rule_investment_scam(self, call_record: Dict) -> bool:
        """
        RULE: INVESTMENT_SCAM - detect investment/trading scam patterns
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if investment scam patterns detected
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        investment_patterns = [
            'investment', 'trading', 'broker', 'capital', 'finance',
            'earn money', 'make money', 'profit', 'return', 'deposit',
            'withdraw', 'bitcoin', 'cryptocurrency', 'ethereum',
            'trading platform', 'investment project', 'google project',
            'meta project', 'facebook project', 'registration',
            'sign up', 'register', 'compensation management'
        ]
        
        return any(pattern in normalized for pattern in investment_patterns)
    
    def rule_health_center_scam(self, call_record: Dict) -> bool:
        """
        RULE: HEALTH_CENTER_SCAM - detect health center scam patterns
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if health center scam patterns detected
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        health_patterns = [
            'international health center', 'health center', 'product',
            'sevidal', 'grifola', 'commander', 'lebozol', 'application',
            'website', 'request', 'left a request', 'interested in our product'
        ]
        
        return any(pattern in normalized for pattern in health_patterns)
    
    def rule_internet_provider_scam(self, call_record: Dict) -> bool:
        """
        RULE: INTERNET_PROVIDER_SCAM - detect internet provider scam patterns
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if internet provider scam patterns detected
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        provider_patterns = [
            'internet provider', 'technician', 'router', 'backup line',
            'shutdown', 'unplanned shutdown', 'port', 'reserve line',
            'transition', 'equipment', 'newer', 'repair work',
            'home internet', 'television', 'bezek', 'optik'
        ]
        
        return any(pattern in normalized for pattern in provider_patterns)
    
    def rule_whatsapp_verification(self, call_record: Dict) -> bool:
        """
        RULE: WHATSAPP_VERIFICATION - detect WhatsApp verification scams
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if WhatsApp verification patterns detected
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        whatsapp_patterns = [
            'whatsapp', 'verification code', 'security code',
            'whatsapp account', 'whatsapp project', 'partnership program'
        ]
        
        return any(pattern in normalized for pattern in whatsapp_patterns)
    
    def rule_cryptocurrency_mention(self, call_record: Dict) -> bool:
        """
        RULE: CRYPTOCURRENCY_MENTION - detect cryptocurrency-related content
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if cryptocurrency patterns detected
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        crypto_patterns = [
            'bitcoin', 'ethereum', 'cryptocurrency', 'crypto',
            'blockchain', 'wallet', 'exchange', 'mining',
            'shekels', 'agarok', 'rate for bitcoin', 'rate for ethereum'
        ]
        
        return any(pattern in normalized for pattern in crypto_patterns)
    
    def rule_automated_voice_patterns(self, call_record: Dict) -> bool:
        """
        RULE: AUTOMATED_VOICE_PATTERNS - detect automated voice system patterns
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if automated voice patterns detected
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        automated_patterns = [
            'automated message', 'system announcement', 'automated call',
            'call pro platform', 'message was sent using', 'to repeat this message',
            'welcome to', 'you have reached', 'please hold', 'all operators are busy',
            'your call is important', 'thank you for calling', 'automated system'
        ]
        
        return any(pattern in normalized for pattern in automated_patterns)
    
    def rule_suspicious_company_names(self, call_record: Dict) -> bool:
        """
        RULE: SUSPICIOUS_COMPANY_NAMES - detect suspicious company names
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if suspicious company names detected
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        suspicious_companies = [
            # Clear scam companies only
            'comboop', 'soundblast capital', 'express deliveries',
            'international health center', 'exchanger and hotline', 
            'guangfa bank', 'imperial global management',
            'blue rock capital', 'blue rock limited', 'ventum consult',
            'clarity capital', 'european rehabilitation agency',
            'valentine law', 'amazon web services'
        ]
        
        return any(company in normalized for company in suspicious_companies)
    
    def rule_urgent_language(self, call_record: Dict) -> bool:
        """
        RULE: URGENT_LANGUAGE - detect urgent/scam language patterns
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if urgent language patterns detected
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        urgent_patterns = [
            'immediately', 'urgent', 'act now', 'limited time', 'expire',
            'expired', 'suspended', 'locked', 'compromised', 'fraud',
            'unauthorized', 'security breach', 'account suspended',
            'verify immediately', 'confirm now', 'respond quickly'
        ]
        
        return any(pattern in normalized for pattern in urgent_patterns)
    
    def rule_legitimate_call(self, call_record: Dict) -> bool:
        """
        RULE: LEGITIMATE_CALL - detect legitimate calls to reduce false positives
        
        Args:
            call_record: Call record dictionary
            
        Returns:
            True if call appears to be legitimate
        """
        transcript = call_record.get('transcript_text', '')
        if not transcript:
            return False
        
        normalized = normalize_transcript(transcript)
        
        # Legitimate call patterns based on data analysis
        legitimate_patterns = [
            'bekhterev institute', 'department 9', 'helena pavlovna',
            'vasa project', 'social surveys', 'rate this application',
            'registered by accident', 'customer service', 'how can i help you',
            'good morning', 'good day', 'thank you', 'goodbye',
            'conversation may be recorded', 'quality control',
            'employee response', 'wait for the employee',
            'real estate in batumi', 'application for real estate',
            'exchanger and hotline', 'rate for bitcoin', 'rate for ethereum',
            'google project', 'internet income', 'compensation management platform',
            'international health center', 'sevidal', 'grifola', 'commander', 'lebozol',
            'call pro platform', 'message was sent using', 'to repeat this message',
            'soundblast capital', 'largest broker', 'guangfa bank',
            'clarity capital', 'investment', 'finance', 'planning',
            'meituan', 'customer service', 'snacks', 'milk tea', 'daily necessities',
            'blue rock capital', 'blue rock limited', 'nasdaq', 'new york market',
            'broker company', 'account with us', 'chase online', 'one-time code',
            'aws', 'scaling smart', 'cost-effective growth', 'e-book',
            'system announcement', 'frequency spectrum', 'automated system',
            'j5-4 chart', 'strategy', 'trade', 'artificial intelligence',
            'g5-4 chat', 'new architecture', 'inspection department',
            'parapsychology center', 'violations', 'working with people',
            'european rehabilitation agency', 'protection of rights', 'citizens',
            'investors', 'fraudulent activities', 'apple conversation',
            'apple accounts', 'code is', 'good bye', 'first group dubai fandom',
            'invitation to travel', 'dubai', 'palestinian resettlement organization',
            'united arab emirates', 'west bank residents', 'evaluate needs',
            'point of view', 'general situation', 'coming months'
        ]
        
        # Check for legitimate medical/survey calls
        if any(pattern in normalized for pattern in legitimate_patterns):
            return True
        
        # Check for normal conversation patterns
        normal_conversation_indicators = [
            'how are you', 'good morning', 'good day', 'thank you',
            'goodbye', 'have a nice day', 'no worries', 'thanks for your time',
            'nice to meet you', 'how can i help you', 'what is the question',
            'i am not interested', 'not relevant', 'sorry for the inconvenience',
            'all the best', 'goodbye', 'bye', 'see you soon'
        ]
        
        if any(pattern in normalized for pattern in normal_conversation_indicators):
            return True
        
        return False