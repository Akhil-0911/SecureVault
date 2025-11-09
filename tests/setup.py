from setuptools import setup, find_packages

setup(
    name="securevault",
    version="0.1",
    packages=find_packages(),
    install_requires=[
        'watchdog==3.0.0',
        'psutil==5.9.5',
        'pyshark==0.6',
        'pyperclip==1.8.2',
        'scikit-learn==1.3.0',
        'spacy==3.6.1',
        'nltk==3.8.1',
        'PySide6',
        'pycryptodome==3.18.0',
        'python-dotenv==1.0.0',
        'SQLAlchemy==2.0.20',
    ],
) 