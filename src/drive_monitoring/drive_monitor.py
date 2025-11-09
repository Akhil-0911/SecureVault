"""
External Drive Detection & Restriction System for SecureVault

Features:
- Real-time USB/external drive detection
- Sensitive data transfer blocking
- Write protection policies
- Device whitelist/blacklist management
- Transfer logging and auditing
- Policy-based access control
"""

import os
import time
import threading
import shutil
import hashlib
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Set, Optional, Tuple
from enum import Enum
from dataclasses import dataclass, field

# Try to import Windows-specific modules
try:
    import win32file
    import win32api
    import win32con
    import win32security
    WIN32_AVAILABLE = True
except ImportError:
    WIN32_AVAILABLE = False
    print("Warning: win32 modules not available. Some drive operations will be limited.")

try:
    from src.utils.logger import get_logger
except ImportError:
    from src.utils.logger import get_logger

try:
    from src.pattern_matcher import PatternMatcher
except ImportError:
    from src.pattern_matcher import PatternMatcher


# ==================== Enums and Data Classes ====================

class DriveAction(Enum):
    """Actions that can be taken on external drives"""
    ALLOW = "allow"
    BLOCK = "block"
    READ_ONLY = "read_only"
    MONITOR = "monitor"
    QUARANTINE = "quarantine"


class TransferStatus(Enum):
    """Status of file transfer operations"""
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    QUARANTINED = "quarantined"
    PENDING_APPROVAL = "pending_approval"


class DriveType(Enum):
    """Types of external drives"""
    USB = "usb"
    EXTERNAL_HDD = "external_hdd"
    NETWORK = "network"
    CD_DVD = "cd_dvd"
    UNKNOWN = "unknown"


@dataclass
class DriveInfo:
    """Information about an external drive"""
    drive_letter: str
    drive_type: DriveType
    volume_name: str
    serial_number: str
    file_system: str
    total_size: int
    free_space: int
    first_seen: datetime
    is_whitelisted: bool = False
    is_blacklisted: bool = False
    last_scan: Optional[datetime] = None
    
    def get_fingerprint(self) -> str:
        """Generate unique fingerprint for the drive"""
        data = f"{self.serial_number}:{self.volume_name}:{self.total_size}"
        return hashlib.sha256(data.encode()).hexdigest()
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for logging and policy evaluation"""
        return {
            'drive_letter': self.drive_letter,
            'drive_type': self.drive_type.value,
            'volume_name': self.volume_name,
            'serial_number': self.serial_number,
            'file_system': self.file_system,
            'total_size': self.total_size,
            'free_space': self.free_space,
            'is_whitelisted': self.is_whitelisted,
            'is_blacklisted': self.is_blacklisted,
            'first_seen': self.first_seen.isoformat() if self.first_seen else None,
            'last_scan': self.last_scan.isoformat() if self.last_scan else None
        }


@dataclass
class TransferAttempt:
    """Record of a file transfer attempt"""
    timestamp: datetime
    drive_letter: str
    file_path: str
    file_size: int
    operation: str  # 'write', 'read', 'delete'
    status: TransferStatus
    user: str
    reason: str = ""
    sensitive_data_found: bool = False
    policy_applied: str = ""
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for logging"""
        return {
            'timestamp': self.timestamp.isoformat(),
            'drive_letter': self.drive_letter,
            'file_path': self.file_path,
            'file_size': self.file_size,
            'operation': self.operation,
            'status': self.status.value,
            'user': self.user,
            'reason': self.reason,
            'sensitive_data_found': self.sensitive_data_found,
            'policy_applied': self.policy_applied
        }


@dataclass
class WriteProtectionPolicy:
    """Write protection policy for external drives"""
    name: str
    enabled: bool = True
    block_all_writes: bool = False
    block_sensitive_files: bool = True
    allowed_extensions: Set[str] = field(default_factory=set)
    blocked_extensions: Set[str] = field(default_factory=set)
    max_file_size: int = 100 * 1024 * 1024  # 100MB default
    require_approval: bool = False
    scan_before_write: bool = True
    departments: Set[str] = field(default_factory=set)  # Empty = all departments
    
    def should_block_file(self, file_path: str, file_size: int, is_sensitive: bool) -> Tuple[bool, str]:
        """
        Determine if a file should be blocked
        Returns: (should_block, reason)
        """
        if not self.enabled:
            return False, ""
        
        if self.block_all_writes:
            return True, "All writes blocked by policy"
        
        # Check file size
        if file_size > self.max_file_size:
            return True, f"File size ({file_size} bytes) exceeds limit ({self.max_file_size} bytes)"
        
        # Check extension
        ext = Path(file_path).suffix.lower()
        
        if self.blocked_extensions and ext in self.blocked_extensions:
            return True, f"File extension '{ext}' is blocked"
        
        if self.allowed_extensions and ext not in self.allowed_extensions:
            return True, f"File extension '{ext}' is not in allowed list"
        
        # Check sensitive data
        if self.block_sensitive_files and is_sensitive:
            return True, "File contains sensitive data"
        
        return False, ""




# ==================== Main Drive Monitor Class ====================

class DriveMonitor:
    """
    Enhanced external drive monitoring and restriction system
    
    Features:
    - Real-time drive detection
    - Sensitive data transfer blocking
    - Write protection policies
    - Device whitelist/blacklist
    - Transfer logging and auditing
    """
    
    def __init__(self, config, policy_engine=None):
        self.config = config
        self.policy_engine = policy_engine
        self.logger = get_logger(__name__)
        
        # Initialize pattern matcher for sensitive data detection
        sensitive_patterns = getattr(config, 'sensitive_patterns', {})
        self.pattern_matcher = PatternMatcher(sensitive_patterns) if sensitive_patterns else None
        
        # Drive tracking
        self.running = False
        self.thread = None
        self.monitored_drives: Dict[str, DriveInfo] = {}
        self.previous_drives: Set[str] = set()
        
        # Whitelist/Blacklist (drive fingerprints)
        self.whitelisted_drives: Set[str] = set()
        self.blacklisted_drives: Set[str] = set()
        
        # Transfer tracking
        self.transfer_history: List[TransferAttempt] = []
        self.blocked_transfers: List[TransferAttempt] = []
        
        # Write protection policies
        self.write_policies: Dict[str, WriteProtectionPolicy] = {}
        self._initialize_default_policies()
        
        # Quarantine directory
        self.quarantine_dir = Path("quarantine/usb")
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        
        # Statistics
        self.stats = {
            'drives_detected': 0,
            'drives_blocked': 0,
            'transfers_allowed': 0,
            'transfers_blocked': 0,
            'sensitive_files_detected': 0,
            'files_quarantined': 0
        }
    
    # ==================== Initialization Methods ====================
    
    def _initialize_default_policies(self):
        """Initialize default write protection policies"""
        
        # Policy 1: Block all writes (strictest)
        self.write_policies['block_all'] = WriteProtectionPolicy(
            name="Block All Writes",
            enabled=False,
            block_all_writes=True,
            block_sensitive_files=True
        )
        
        # Policy 2: Block sensitive data only (recommended)
        self.write_policies['block_sensitive'] = WriteProtectionPolicy(
            name="Block Sensitive Data",
            enabled=True,
            block_all_writes=False,
            block_sensitive_files=True,
            scan_before_write=True,
            max_file_size=100 * 1024 * 1024
        )
        
        # Policy 3: Monitor only (least restrictive)
        self.write_policies['monitor_only'] = WriteProtectionPolicy(
            name="Monitor Only",
            enabled=False,
            block_all_writes=False,
            block_sensitive_files=False,
            scan_before_write=True
        )
        
        # Policy 4: Restricted extensions
        self.write_policies['restricted_extensions'] = WriteProtectionPolicy(
            name="Restricted Extensions",
            enabled=False,
            blocked_extensions={'.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs'},
            block_sensitive_files=True,
            scan_before_write=True
        )
        
        self.logger.info(f"Initialized {len(self.write_policies)} write protection policies")
    
    # ==================== Drive Management Methods ====================

    def start(self):
        """Start the drive monitoring system"""
        if self.running:
            return

        self.running = True
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True
        self.thread.start()

    def stop(self):
        """Stop the drive monitoring system"""
        self.running = False
        if self.thread:
            self.thread.join()

    def _run(self):
        """Run the drive monitoring system with enhanced detection"""
        try:
            self.logger.info("Enhanced drive monitoring system started")
            
            while self.running:
                try:
                    # Get list of removable drives
                    current_drives = self._get_removable_drives()
                    current_drive_letters = set(current_drives.keys())
                    
                    # Detect new drives
                    new_drives = current_drive_letters - self.previous_drives
                    for drive_letter in new_drives:
                        drive_info = current_drives[drive_letter]
                        self._handle_new_drive(drive_info)
                    
                    # Detect removed drives
                    removed_drives = self.previous_drives - current_drive_letters
                    for drive_letter in removed_drives:
                        if drive_letter in self.monitored_drives:
                            self._handle_removed_drive(drive_letter)
                    
                    # Update tracked drives
                    self.previous_drives = current_drive_letters
                    
                    time.sleep(2)  # Check every 2 seconds
                    
                except Exception as e:
                    self.logger.error(f"Error in drive monitoring loop: {str(e)}")
                    time.sleep(5)
                    
        except Exception as e:
            self.logger.error(f"Fatal error in drive monitoring system: {str(e)}")
            self.running = False

    def _get_removable_drives(self) -> Dict[str, DriveInfo]:
        """
        Get detailed information about all removable drives
        Returns: Dictionary mapping drive letters to DriveInfo objects
        """
        drives = {}
        bitmask = win32api.GetLogicalDrives()
        
        for letter in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ':
            if bitmask & 1:
                drive_letter = f"{letter}:"
                try:
                    drive_type_win = win32file.GetDriveType(drive_letter)
                    
                    # Only monitor REMOVABLE drives (USB, external drives)
                    # Skip FIXED drives (C:, D: system drives)
                    if drive_type_win == win32con.DRIVE_REMOVABLE:
                        # Get drive information
                        drive_info = self._get_drive_info(drive_letter, drive_type_win)
                        if drive_info:
                            drives[drive_letter] = drive_info
                            
                except Exception as e:
                    self.logger.debug(f"Error checking drive {drive_letter}: {str(e)}")
            
            bitmask >>= 1
        
        return drives

    def _get_drive_info(self, drive_letter: str, drive_type_win: int) -> Optional[DriveInfo]:
        """Get detailed information about a specific drive"""
        try:
            # Get volume information
            try:
                volume_info = win32api.GetVolumeInformation(drive_letter + "\\")
                volume_name = volume_info[0]
                serial_number = str(volume_info[1])
                file_system = volume_info[4]
            except:
                volume_name = "Unknown"
                serial_number = "0"
                file_system = "Unknown"
            
            # Get drive space information
            try:
                free_bytes, total_bytes, _ = win32api.GetDiskFreeSpaceEx(drive_letter + "\\")
            except:
                free_bytes = 0
                total_bytes = 0
            
            # Determine drive type
            if drive_type_win == win32con.DRIVE_REMOVABLE:
                drive_type = DriveType.USB
            elif drive_type_win == win32con.DRIVE_FIXED:
                # Could be external HDD - check if removable media
                drive_type = DriveType.EXTERNAL_HDD
            else:
                drive_type = DriveType.UNKNOWN
            
            drive_info = DriveInfo(
                drive_letter=drive_letter,
                drive_type=drive_type,
                volume_name=volume_name,
                serial_number=serial_number,
                file_system=file_system,
                total_size=total_bytes,
                free_space=free_bytes,
                first_seen=datetime.now()
            )
            
            # Check whitelist/blacklist
            fingerprint = drive_info.get_fingerprint()
            drive_info.is_whitelisted = fingerprint in self.whitelisted_drives
            drive_info.is_blacklisted = fingerprint in self.blacklisted_drives
            
            return drive_info
            
        except Exception as e:
            self.logger.error(f"Error getting drive info for {drive_letter}: {str(e)}")
            return None

    def _handle_new_drive(self, drive_info: DriveInfo):
        """
        Handle newly connected external drive with policy enforcement
        """
        try:
            drive_letter = drive_info.drive_letter
            self.logger.info(f"New drive detected: {drive_letter} ({drive_info.volume_name})")
            
            self.stats['drives_detected'] += 1
            
            # Add to monitored drives
            self.monitored_drives[drive_letter] = drive_info
            
            # Check blacklist first
            if drive_info.is_blacklisted:
                self.logger.warning(f"Drive {drive_letter} is blacklisted - blocking access")
                self._block_drive_access(drive_info, "Drive is blacklisted")
                self.stats['drives_blocked'] += 1
                return
            
            # Check policy engine if available
            if self.policy_engine:
                try:
                    # Only apply policy checks for removable/external drives, not system drives
                    is_removable = drive_info.drive_type in [DriveType.USB, DriveType.EXTERNAL_HDD]
                    
                    # Check if drive access is allowed by policy engine
                    context = {
                        'device_type': 'removable' if is_removable else 'fixed',
                        'drive_letter': drive_letter,
                        'is_removable_media': is_removable,
                        'action': 'drive_connection'
                    }
                    
                    # Only evaluate policies for removable drives
                    if is_removable:
                        # Use general policy evaluation
                        policy_results = self.policy_engine.evaluate_all_policies(context)
                        for policy_name, actions in policy_results.items():
                            from src.security_policy.policy_engine import PolicyAction
                            if PolicyAction.BLOCK in actions:
                                self.logger.warning(f"Drive {drive_letter} blocked by policy: {policy_name}")
                                self._block_drive_access(drive_info, f"Policy: {policy_name}")
                                self.stats['drives_blocked'] += 1
                                return
                except Exception as e:
                    self.logger.debug(f"Policy engine check skipped: {e}")
            
            # Check configuration
            block_all = getattr(self.config, 'block_external_drives', False)
            if isinstance(self.config, dict):
                block_all = self.config.get('security_policies', {}).get('block_external_drives', False)
            
            if block_all and not drive_info.is_whitelisted:
                self.logger.warning(f"Drive {drive_letter} blocked by configuration")
                self._block_drive_access(drive_info, "External drives blocked by policy")
                self.stats['drives_blocked'] += 1
                return
            
            # Apply write protection if configured
            if self._should_apply_write_protection(drive_info):
                self._apply_write_protection(drive_info)
            
            # Scan drive for sensitive data
            self._scan_drive(drive_info)
            
            # Log connection
            self._log_drive_connection(drive_info, "connected")
            
        except Exception as e:
            self.logger.error(f"Error handling new drive: {str(e)}")

    def _handle_removed_drive(self, drive_letter: str):
        """Handle drive removal"""
        try:
            if drive_letter in self.monitored_drives:
                drive_info = self.monitored_drives[drive_letter]
                self.logger.info(f"Drive removed: {drive_letter} ({drive_info.volume_name})")
                
                # Log disconnection
                self._log_drive_connection(drive_info, "disconnected")
                
                # Remove from monitored drives
                del self.monitored_drives[drive_letter]
                
        except Exception as e:
            self.logger.error(f"Error handling removed drive {drive_letter}: {str(e)}")

            self.logger.error(f"Error handling removed drive {drive_letter}: {str(e)}")
    
    # ==================== Drive Protection Methods ====================
    
    def _block_drive_access(self, drive_info: DriveInfo, reason: str):
        """
        Block all access to a drive
        """
        try:
            drive_letter = drive_info.drive_letter
            
            # Try to set read-only attribute
            try:
                win32file.SetFileAttributes(
                    f"{drive_letter}\\",
                    win32con.FILE_ATTRIBUTE_READONLY
                )
                self.logger.warning(f"Drive {drive_letter} set to read-only: {reason}")
            except Exception as e:
                self.logger.error(f"Could not set drive {drive_letter} to read-only: {str(e)}")
            
            # Log the block action
            self._log_drive_action(drive_info, DriveAction.BLOCK, reason)
            
        except Exception as e:
            self.logger.error(f"Error blocking drive access: {str(e)}")
    
    def _should_apply_write_protection(self, drive_info: DriveInfo) -> bool:
        """Determine if write protection should be applied"""
        # Check if any write protection policy is enabled
        for policy in self.write_policies.values():
            if policy.enabled:
                return True
        return False
    
    def _apply_write_protection(self, drive_info: DriveInfo):
        """
        Apply write protection to the drive
        """
        try:
            drive_letter = drive_info.drive_letter
            
            # Find active write protection policy
            active_policy = None
            for policy in self.write_policies.values():
                if policy.enabled:
                    active_policy = policy
                    break
            
            if not active_policy:
                return
            
            if active_policy.block_all_writes:
                # Block all writes - set drive to read-only
                try:
                    win32file.SetFileAttributes(
                        f"{drive_letter}\\",
                        win32con.FILE_ATTRIBUTE_READONLY
                    )
                    self.logger.info(f"Write protection applied to {drive_letter} (read-only mode)")
                    self._log_drive_action(drive_info, DriveAction.READ_ONLY, f"Policy: {active_policy.name}")
                except Exception as e:
                    self.logger.error(f"Could not apply read-only protection: {str(e)}")
            else:
                # Monitor mode - log but don't block
                self.logger.info(f"Write monitoring enabled for {drive_letter} (Policy: {active_policy.name})")
                self._log_drive_action(drive_info, DriveAction.MONITOR, f"Policy: {active_policy.name}")
                
        except Exception as e:
            self.logger.error(f"Error applying write protection: {str(e)}")
    
    # ==================== Sensitive Data Detection ====================
    
    def _scan_drive(self, drive_info: DriveInfo):
        """
        Scan drive for sensitive data
        """
        try:
            drive_letter = drive_info.drive_letter
            self.logger.info(f"Scanning drive {drive_letter} for sensitive data...")
            
            drive_info.last_scan = datetime.now()
            sensitive_files_found = []
            files_scanned = 0
            max_files_to_scan = 1000  # Limit to avoid performance issues
            
            try:
                for root, dirs, files in os.walk(f"{drive_letter}\\"):
                    if not self.running:
                        break
                    
                    for file_name in files:
                        if files_scanned >= max_files_to_scan:
                            self.logger.warning(f"Scan limit reached ({max_files_to_scan} files)")
                            break
                        
                        file_path = os.path.join(root, file_name)
                        files_scanned += 1
                        
                        try:
                            # Check file size
                            file_size = os.path.getsize(file_path)
                            max_scan_size = 50 * 1024 * 1024  # 50MB
                            
                            if file_size > max_scan_size:
                                continue
                            
                            # Check for sensitive data using pattern matcher
                            if self.pattern_matcher:
                                is_sensitive = self._check_file_for_sensitive_data(file_path)
                                if is_sensitive:
                                    sensitive_files_found.append(file_path)
                                    self.stats['sensitive_files_detected'] += 1
                                    self.logger.warning(f"Sensitive data detected: {file_path}")
                                    
                                    # Handle based on policy
                                    self._handle_sensitive_file_on_drive(drive_info, file_path, file_size)
                        
                        except Exception as e:
                            self.logger.debug(f"Error scanning file {file_path}: {str(e)}")
                    
                    if files_scanned >= max_files_to_scan:
                        break
            
            except Exception as e:
                self.logger.error(f"Error walking drive {drive_letter}: {str(e)}")
            
            self.logger.info(f"Drive scan complete: {files_scanned} files scanned, {len(sensitive_files_found)} sensitive files found")
            
        except Exception as e:
            self.logger.error(f"Error scanning drive: {str(e)}")
    
    def _check_file_for_sensitive_data(self, file_path: str) -> bool:
        """
        Check if a file contains sensitive data
        Returns: True if sensitive data found
        """
        try:
            if not self.pattern_matcher:
                return False
            
            # Try to scan file content
            try:
                result = self.pattern_matcher.scan_file(file_path)
                return bool(result)
            except:
                # If can't read file content, check filename patterns
                file_name = os.path.basename(file_path).lower()
                sensitive_keywords = ['password', 'confidential', 'secret', 'private', 
                                    'ssn', 'credit', 'financial', 'salary', 'proprietary']
                return any(keyword in file_name for keyword in sensitive_keywords)
        
        except Exception as e:
            self.logger.debug(f"Error checking file for sensitive data: {str(e)}")
            return False
    
    def _handle_sensitive_file_on_drive(self, drive_info: DriveInfo, file_path: str, file_size: int):
        """
        Handle detection of sensitive file on external drive
        """
        try:
            # Find active policy
            active_policy = None
            for policy in self.write_policies.values():
                if policy.enabled:
                    active_policy = policy
                    break
            
            if not active_policy:
                return
            
            # Create transfer attempt record
            transfer = TransferAttempt(
                timestamp=datetime.now(),
                drive_letter=drive_info.drive_letter,
                file_path=file_path,
                file_size=file_size,
                operation='existing',
                status=TransferStatus.BLOCKED if active_policy.block_sensitive_files else TransferStatus.ALLOWED,
                user=os.getenv('USERNAME', 'Unknown'),
                sensitive_data_found=True,
                policy_applied=active_policy.name,
                reason="Sensitive data detected on external drive"
            )
            
            if active_policy.block_sensitive_files:
                # Quarantine the file
                self._quarantine_file(file_path, drive_info.drive_letter)
                transfer.status = TransferStatus.QUARANTINED
                self.blocked_transfers.append(transfer)
            else:
                # Just log it
                self.transfer_history.append(transfer)
            
        except Exception as e:
            self.logger.error(f"Error handling sensitive file: {str(e)}")
    
    # ==================== File Transfer Monitoring ====================
    
    def check_file_transfer(self, file_path: str, destination: str, operation: str = 'write') -> Tuple[bool, str]:
        """
        Check if a file transfer to external drive should be allowed
        
        Args:
            file_path: Source file path
            destination: Destination path (on external drive)
            operation: 'write', 'read', 'delete'
        
        Returns:
            (allowed, reason) tuple
        """
        try:
            # Extract drive letter from destination
            drive_letter = os.path.splitdrive(destination)[0]
            
            if not drive_letter or drive_letter not in self.monitored_drives:
                return True, "Not an external drive"
            
            drive_info = self.monitored_drives[drive_letter]
            
            # Check if drive is blacklisted
            if drive_info.is_blacklisted:
                return False, "Drive is blacklisted"
            
            # Get file size
            try:
                file_size = os.path.getsize(file_path)
            except:
                file_size = 0
            
            # Check for sensitive data
            is_sensitive = self._check_file_for_sensitive_data(file_path)
            
            # Check against all active policies
            for policy in self.write_policies.values():
                if not policy.enabled:
                    continue
                
                should_block, reason = policy.should_block_file(file_path, file_size, is_sensitive)
                if should_block:
                    # Log blocked transfer
                    transfer = TransferAttempt(
                        timestamp=datetime.now(),
                        drive_letter=drive_letter,
                        file_path=destination,
                        file_size=file_size,
                        operation=operation,
                        status=TransferStatus.BLOCKED,
                        user=os.getenv('USERNAME', 'Unknown'),
                        sensitive_data_found=is_sensitive,
                        policy_applied=policy.name,
                        reason=reason
                    )
                    self.blocked_transfers.append(transfer)
                    self.stats['transfers_blocked'] += 1
                    
                    self.logger.warning(f"File transfer blocked: {file_path} -> {destination} ({reason})")
                    return False, reason
            
            # Transfer allowed - log it
            transfer = TransferAttempt(
                timestamp=datetime.now(),
                drive_letter=drive_letter,
                file_path=destination,
                file_size=file_size,
                operation=operation,
                status=TransferStatus.ALLOWED,
                user=os.getenv('USERNAME', 'Unknown'),
                sensitive_data_found=is_sensitive,
                policy_applied="Monitoring",
                reason="Transfer allowed"
            )
            self.transfer_history.append(transfer)
            self.stats['transfers_allowed'] += 1
            
            return True, "Transfer allowed"
            
        except Exception as e:
            self.logger.error(f"Error checking file transfer: {str(e)}")
            return False, f"Error: {str(e)}"
    
    def _quarantine_file(self, file_path: str, drive_letter: str):
        """
        Quarantine a sensitive file from external drive
        """
        try:
            # Create quarantine subdirectory for this drive
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            quarantine_subdir = self.quarantine_dir / f"{drive_letter.replace(':', '')}_{timestamp}"
            quarantine_subdir.mkdir(parents=True, exist_ok=True)
            
            # Copy file to quarantine
            file_name = os.path.basename(file_path)
            quarantine_path = quarantine_subdir / file_name
            
            shutil.copy2(file_path, quarantine_path)
            
            # Try to delete original
            try:
                os.remove(file_path)
                self.logger.info(f"Quarantined and removed: {file_path}")
            except:
                self.logger.warning(f"Quarantined but could not remove: {file_path}")
            
            self.stats['files_quarantined'] += 1
            
        except Exception as e:
            self.logger.error(f"Error quarantining file: {str(e)}")
    
    # ==================== Whitelist/Blacklist Management ====================
    
    def add_to_whitelist(self, drive_info: DriveInfo):
        """Add a drive to the whitelist"""
        fingerprint = drive_info.get_fingerprint()
        self.whitelisted_drives.add(fingerprint)
        drive_info.is_whitelisted = True
        self.logger.info(f"Drive {drive_info.drive_letter} added to whitelist")
    
    def add_to_blacklist(self, drive_info: DriveInfo):
        """Add a drive to the blacklist"""
        fingerprint = drive_info.get_fingerprint()
        self.blacklisted_drives.add(fingerprint)
        drive_info.is_blacklisted = True
        self.logger.info(f"Drive {drive_info.drive_letter} added to blacklist")
    
    def remove_from_whitelist(self, fingerprint: str):
        """Remove a drive from whitelist"""
        if fingerprint in self.whitelisted_drives:
            self.whitelisted_drives.remove(fingerprint)
            self.logger.info("Drive removed from whitelist")
    
    def remove_from_blacklist(self, fingerprint: str):
        """Remove a drive from blacklist"""
        if fingerprint in self.blacklisted_drives:
            self.blacklisted_drives.remove(fingerprint)
            self.logger.info("Drive removed from blacklist")
    
    # ==================== Policy Management ====================
    
    def add_write_policy(self, policy: WriteProtectionPolicy):
        """Add or update a write protection policy"""
        self.write_policies[policy.name] = policy
        self.logger.info(f"Added write protection policy: {policy.name}")
    
    def enable_policy(self, policy_name: str):
        """Enable a write protection policy"""
        if policy_name in self.write_policies:
            self.write_policies[policy_name].enabled = True
            self.logger.info(f"Enabled policy: {policy_name}")
    
    def disable_policy(self, policy_name: str):
        """Disable a write protection policy"""
        if policy_name in self.write_policies:
            self.write_policies[policy_name].enabled = False
            self.logger.info(f"Disabled policy: {policy_name}")
    
    def get_active_policies(self) -> List[WriteProtectionPolicy]:
        """Get list of active write protection policies"""
        return [p for p in self.write_policies.values() if p.enabled]
    
    # ==================== Logging and Reporting ====================
    
    def _log_drive_connection(self, drive_info: DriveInfo, event: str):
        """Log drive connection/disconnection event"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'event': event,
            'drive_letter': drive_info.drive_letter,
            'volume_name': drive_info.volume_name,
            'serial_number': drive_info.serial_number,
            'drive_type': drive_info.drive_type.value,
            'total_size': drive_info.total_size,
            'is_whitelisted': drive_info.is_whitelisted,
            'is_blacklisted': drive_info.is_blacklisted
        }
        self.logger.info(f"Drive {event}: {log_entry}")
    
    def _log_drive_action(self, drive_info: DriveInfo, action: DriveAction, reason: str):
        """Log drive action taken"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'drive_letter': drive_info.drive_letter,
            'action': action.value,
            'reason': reason,
            'user': os.getenv('USERNAME', 'Unknown')
        }
        self.logger.info(f"Drive action: {log_entry}")
    
    def get_transfer_history(self, drive_letter: Optional[str] = None) -> List[Dict]:
        """Get transfer history, optionally filtered by drive"""
        if drive_letter:
            return [t.to_dict() for t in self.transfer_history if t.drive_letter == drive_letter]
        return [t.to_dict() for t in self.transfer_history]
    
    def get_blocked_transfers(self) -> List[Dict]:
        """Get list of blocked transfers"""
        return [t.to_dict() for t in self.blocked_transfers]
    
    def get_statistics(self) -> Dict:
        """Get monitoring statistics"""
        return {
            **self.stats,
            'active_drives': len(self.monitored_drives),
            'whitelisted_drives': len(self.whitelisted_drives),
            'blacklisted_drives': len(self.blacklisted_drives),
            'active_policies': len(self.get_active_policies()),
            'total_transfers': len(self.transfer_history),
            'total_blocked': len(self.blocked_transfers)
        }
    
    def get_monitored_drives(self) -> List[Dict]:
        """Get list of currently monitored drives"""
        return [
            {
                'drive_letter': info.drive_letter,
                'volume_name': info.volume_name,
                'drive_type': info.drive_type.value,
                'total_size': info.total_size,
                'free_space': info.free_space,
                'is_whitelisted': info.is_whitelisted,
                'is_blacklisted': info.is_blacklisted,
                'first_seen': info.first_seen.isoformat(),
                'last_scan': info.last_scan.isoformat() if info.last_scan else None
            }
            for info in self.monitored_drives.values()
        ]


# ==================== Helper Functions ====================

def format_size(bytes_size: int) -> str:
    """Format bytes to human-readable size"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_size < 1024.0:
            return f"{bytes_size:.2f} {unit}"
        bytes_size /= 1024.0
    return f"{bytes_size:.2f} PB"
 