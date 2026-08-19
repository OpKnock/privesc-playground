# Privesc Playground — just commands

default:
	@just --list

test:
	python -m pytest -q

test-v:
	python -m pytest -v

scan:
	python -m privesc scan

demos:
	python -m privesc demos

harden:
	python -m privesc harden

clean:
	rm -rf .pytest_cache build dist *.egg-info __pycache__
