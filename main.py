#!/usr/bin/env python3
import os
import sys

# Ensure the root directory is in python path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from gui.app import main

if __name__ == "__main__":
    main()
