"""Lets ``python -m skillguard`` work like the ``skillguard`` command."""

import sys

from .cli import main

sys.exit(main())
