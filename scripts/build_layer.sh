#!/usr/bin/env bash
set -euo pipefail

rm -rf build/crypto_layer build/crypto_layer.zip
mkdir -p build/crypto_layer/python

pip install \
  --platform manylinux_2_34_x86_64 \
  --platform manylinux_2_28_x86_64 \
  --platform manylinux2014_x86_64 \
  --implementation cp \
  --python-version 3.12 \
  --only-binary=:all: \
  --target build/crypto_layer/python \
  "cryptography>=43.0.0"

echo "Built AWS Lambda cryptography layer cleanly in build/crypto_layer/python"
