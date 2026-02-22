from app import app
import mongodb

# Test that app can use MongoDB
with app.app_context():
    stats = mongodb.get_scan_stats()
    print('App MongoDB access works:', stats['total_scans'] >= 0)
    
# Test a scan save
scan_id = mongodb.save_scan(
    scan_type='test',
    content='test content',
    is_scam=False,
    confidence=0.5,
    explanation='test',
    real_url=None,
    user_id=None
)
print('Scan save result:', scan_id)
