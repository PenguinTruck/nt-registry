test:
	python3 tests/test_registry.py

clean:
	rm -rf __pycache__ registry/__pycache__ tests/__pycache__ build dist *.egg-info

.PHONY: test clean
