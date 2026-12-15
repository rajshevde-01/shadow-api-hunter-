import pytest
from src.core import ShadowAnalyzer

def test_shadow_detection():
    config = {
        'global': {'entropy_threshold': 4.0},
        'known_endpoints': ['/api/v1/safe'],
        'pii_patterns': {'email': r'[a-z]+@[a-z]+\.com'},
        'ignored_extensions': ['.png']
    }
    analyzer = ShadowAnalyzer(config)
    
    # Test shadow endpoint
    line = '127.0.0.1 - - [01/Jan/2023] "GET /api/v1/hidden HTTP/1.1" 200'
    res = analyzer.process_line(line, 'clf')
    assert res['is_shadow'] is True
    
    # Test known endpoint
    line_safe = '127.0.0.1 - - [01/Jan/2023] "GET /api/v1/safe HTTP/1.1" 200'
    res_safe = analyzer.process_line(line_safe, 'clf')
    assert res_safe['is_shadow'] is False

def test_pii_detection():
    config = {
        'global': {'entropy_threshold': 4.0},
        'pii_patterns': {'email': r'[a-z]+@[a-z]+\.com'}
    }
    analyzer = ShadowAnalyzer(config)
    line = '127.0.0.1 - - [01/Jan/2023] "GET /search?user=test@example.com HTTP/1.1" 200'
    res = analyzer.process_line(line, 'clf')
    assert 'email' in res['pii']