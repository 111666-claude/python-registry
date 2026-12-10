#!/usr/bin/env python
"""
Pytest bootstrap for the in-tree ``Registry`` package.

The project is normally installed (``pip install -e .``) before running the
suite, as .travis.yml does.  When the tests are invoked directly with the
``pytest`` console script from a source checkout, the repository root is not
on ``sys.path`` and ``import Registry`` fails during collection.  This
conftest adds the checkout root so that both ``pytest`` and
``python -m pytest`` work without an installation.
"""
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
