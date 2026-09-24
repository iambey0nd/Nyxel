from cryptography.fernet import Fernet
import os

class CryptoManager:
    """
    Industrial Encryption Utility.
    Handles the encryption/decryption of tasks between the Boss and the Agents.
    """
    def __init__(self, key_path="config/secret.key"):
        self.key_path = key_path
        self.key = self._load_or_generate_key()
        self.cipher = Fernet(self.key)

    def _load_or_generate_key(self):
        # If the key doesn't exist, create it (The Boss usually does this first)
        if not os.path.exists(self.key_path):
            key = Fernet.generate_key()
            with open(self.key_path, "wb") as key_file:
                key_file.write(key)
            return key
        # Otherwise, load the existing key
        with open(self.key_path, "rb") as key_file:
            return key_file.read()

    def encrypt_data(self, data_string):
        """Encrypts a string (like a JSON chunk of passwords)"""
        return self.cipher.encrypt(data_string.encode()).decode()

    def decrypt_data(self, encrypted_string):
        """Decrypts a string back to original format"""
        return self.cipher.decrypt(encrypted_string.encode()).decode()