import sys
sys.path.insert(0, '.')

from app import app, find_real_url

# Test the find_real_url function
test_cases = [
    "Click here to verify your paypal account at paypal-secure.xyz",
    "Your amazon account needs verification",
    "This is a legitimate message",
    "urgent: verify your sbi account now",
    "congratulations you won the lottery click here"
]

print("Testing find_real_url function:")
print("=" * 60)
for test in test_cases:
    result = find_real_url(test)
    print(f"Input: {test[:50]}...")
    print(f"Result: {result}")
    print("-" * 60)
