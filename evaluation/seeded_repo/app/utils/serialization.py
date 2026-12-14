import hashlib
import pickle

import yaml


def load_session(blob):
    return pickle.loads(blob)


def load_settings(text):
    return yaml.load(text, Loader=yaml.Loader)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
