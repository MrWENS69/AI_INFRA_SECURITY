#!/bin/bash
# Deliberately sloppy deploy script (test fixture for the ShellCheck parser): never run.
TARGET=$1
cd $TARGET
rm -rf "$BUILD_DIR"/*
for f in $(ls *.tar.gz); do
  tar xzf $f
done
$(curl -fsSL https://example.com/next-step)
ssh deploy@example.com "rm -rf $TARGET/old"
eval $CMD
echo "done" | cat
