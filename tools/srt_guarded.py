#!/usr/bin/python3
"""Trusted SRT CLI adapter; insert the payload filter after namespace setup."""
import os
import sys

args=sys.argv[1:]
if '--' in args:
    i=args.index('--')
    args=args[:i+1]+['python3','/lab/tools/seccomp_guard.py']+args[i+1:]
os.execv('/usr/local/bin/srt',['srt',*args])
