#!/bin/bash

echo "======================================================"
echo "🎯 Credential Stuffing Test Environment Setup"
echo "======================================================"
echo ""

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is not installed"
    echo "Please install Python 3 first"
    exit 1
fi

echo "✅ Python 3 found"
echo ""

# Install dependencies
echo "📦 Installing dependencies..."
pip install -r requirements.txt --break-system-packages

if [ $? -eq 0 ]; then
    echo "✅ Dependencies installed"
else
    echo "❌ Failed to install dependencies"
    exit 1
fi

echo ""
echo "======================================================"
echo "✅ Setup complete!"
echo "======================================================"
echo ""
echo "🚀 To start the test target:"
echo "   python target_app.py"
echo ""
echo "🧪 To verify setup:"
echo "   python test_setup.py"
echo ""
echo "📊 To analyze attack results:"
echo "   python analyze_attack.py"
echo ""
echo "📖 For detailed instructions, see README.md"
echo ""
