try:
    from hypothesis import settings
except ImportError:  # property tests skip themselves; CI installs hypothesis
    settings = None
else:
    settings.register_profile("gate", max_examples=300, deadline=None, database=None, derandomize=True)
    settings.load_profile("gate")
