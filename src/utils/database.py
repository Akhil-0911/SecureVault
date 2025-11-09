
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Boolean, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from datetime import datetime
from src.utils.logger import get_logger

Base = declarative_base()
logger = get_logger(__name__)

class FileActivity(Base):
    __tablename__ = 'file_activities'
    
    id = Column(Integer, primary_key=True)
    file_path = Column(String)
    activity_type = Column(String)  # created, modified, deleted
    timestamp = Column(DateTime, default=datetime.utcnow)
    sensitive_data_detected = Column(Boolean, default=False)
    risk_level = Column(String)  # low, medium, high

class EmailActivity(Base):
    __tablename__ = 'email_activities'
    
    id = Column(Integer, primary_key=True)
    email_id = Column(String)
    sender = Column(String)
    recipient = Column(String)
    subject = Column(String)
    timestamp = Column(DateTime, default=datetime.utcnow)
    has_attachment = Column(Boolean, default=False)
    sensitive_data_detected = Column(Boolean, default=False)
    risk_level = Column(String)

class ClipboardActivity(Base):
    __tablename__ = 'clipboard_activities'
    
    id = Column(Integer, primary_key=True)
    content_type = Column(String)  # text, image, file
    timestamp = Column(DateTime, default=datetime.utcnow)
    sensitive_data_detected = Column(Boolean, default=False)
    risk_level = Column(String)

class DriveActivity(Base):
    __tablename__ = 'drive_activities'
    
    id = Column(Integer, primary_key=True)
    drive_letter = Column(String)
    activity_type = Column(String)  # connected, disconnected, accessed
    timestamp = Column(DateTime, default=datetime.utcnow)
    sensitive_data_detected = Column(Boolean, default=False)
    risk_level = Column(String)

def init_db(database_url):
    try:
        engine = create_engine(database_url)
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)
        logger.info("Database initialized successfully")
        return Session()
    except Exception as e:
        logger.error(f"Error initializing database: {str(e)}")
        raise 
