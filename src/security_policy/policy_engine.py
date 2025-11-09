
import os
import json
import shutil
from enum import Enum
from typing import Dict, List, Optional, Any, Set
from datetime import datetime
from dataclasses import dataclass, asdict
from src.utils.logger import get_logger

class PolicyAction(Enum):
    BLOCK = "block"          # Block the action completely
    LOG = "log"              # Only log the action
    ALERT = "alert"          # Generate an alert
    QUARANTINE = "quarantine"  # Move file to quarantine
    ALLOW = "allow"          # Explicitly allow the action
    APPROVE = "approve"      # Require admin approval

class PolicyLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class Department(Enum):
    IT = "it"
    HR = "hr"
    FINANCE = "finance"
    SALES = "sales"
    MARKETING = "marketing"
    EXECUTIVE = "executive"
    DEVELOPER = "developer"
    ADMIN = "admin"
    GUEST = "guest"

class ConditionOperator(Enum):
    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"
    GREATER_THAN = "greater_than"
    LESS_THAN = "less_than"
    IN = "in"
    NOT_IN = "not_in"
    MATCHES_REGEX = "matches_regex"

@dataclass
class PolicyCondition:
    field: str                      # Field to check (e.g., "file_type", "file_size")
    operator: ConditionOperator     # Comparison operator
    value: Any                      # Value to compare against
    
    def evaluate(self, context: Dict) -> bool:
        if self.field not in context:
            return False
        
        context_value = context[self.field]
        
        if self.operator == ConditionOperator.EQUALS:
            return context_value == self.value
        elif self.operator == ConditionOperator.NOT_EQUALS:
            return context_value != self.value
        elif self.operator == ConditionOperator.CONTAINS:
            return self.value in str(context_value)
        elif self.operator == ConditionOperator.NOT_CONTAINS:
            return self.value not in str(context_value)
        elif self.operator == ConditionOperator.GREATER_THAN:
            return context_value > self.value
        elif self.operator == ConditionOperator.LESS_THAN:
            return context_value < self.value
        elif self.operator == ConditionOperator.IN:
            return context_value in self.value
        elif self.operator == ConditionOperator.NOT_IN:
            return context_value not in self.value
        elif self.operator == ConditionOperator.MATCHES_REGEX:
            import re
            return bool(re.match(self.value, str(context_value)))
        
        return False

@dataclass
class RolePolicy:
    department: Department
    allowed_actions: Set[str]       # Allowed actions for this role
    denied_actions: Set[str]        # Explicitly denied actions
    file_size_limit: int            # Max file size in bytes (0 = unlimited)
    allowed_file_types: Set[str]    # Allowed file extensions
    denied_file_types: Set[str]     # Denied file extensions
    allowed_paths: Set[str]         # Allowed directory paths
    denied_paths: Set[str]          # Denied directory paths
    can_use_removable_media: bool   # Can access USB/external drives
    can_send_email: bool            # Can send emails
    can_print: bool                 # Can print documents
    requires_approval: bool         # Requires admin approval for sensitive actions
    max_daily_operations: int       # Max operations per day (0 = unlimited)
    
    def __init__(self, department: Department):
        self.department = department
        self.allowed_actions = set()
        self.denied_actions = set()
        self.file_size_limit = 0
        self.allowed_file_types = set()
        self.denied_file_types = set()
        self.allowed_paths = set()
        self.denied_paths = set()
        self.can_use_removable_media = True
        self.can_send_email = True
        self.can_print = True
        self.requires_approval = False
        self.max_daily_operations = 0

class SecurityPolicy:
    def __init__(self, name: str, description: str, level: PolicyLevel, enabled: bool = True):
        self.name = name
        self.description = description
        self.level = level
        self.enabled = enabled
        self.actions: List[PolicyAction] = []
        self.conditions: List[PolicyCondition] = []
        self.roles: List[Department] = []  # Roles this policy applies to
        self.priority: int = 0  # Higher priority policies are evaluated first
        self.created_at = datetime.now()
        self.updated_at = datetime.now()
        self.created_by: str = "system"
        self.all_conditions_required: bool = True  # AND vs OR for conditions
        
    def add_condition(self, field: str, operator: ConditionOperator, value: Any):
        condition = PolicyCondition(field, operator, value)
        self.conditions.append(condition)
        
    def add_action(self, action: PolicyAction):
        if action not in self.actions:
            self.actions.append(action)
    
    def applies_to_role(self, department: Department) -> bool:
        if not self.roles:  # Empty roles list means applies to all
            return True
        return department in self.roles
    
    def evaluate_conditions(self, context: Dict) -> bool:
        if not self.conditions:
            return True  # No conditions means always applies
        
        if self.all_conditions_required:
            # AND - all conditions must be true
            return all(cond.evaluate(context) for cond in self.conditions)
        else:
            # OR - at least one condition must be true
            return any(cond.evaluate(context) for cond in self.conditions)


class PolicyEngine:
    
    def __init__(self, config):
        self.config = config
        self.logger = get_logger(__name__)
        self.policies: Dict[str, SecurityPolicy] = {}
        self.role_policies: Dict[Department, RolePolicy] = {}
        self.quarantine_dir = config.security_settings.get('quarantine_directory', './quarantine')
        self.policy_history: List[Dict] = []  # Track policy enforcement history
        self.approval_queue: List[Dict] = []  # Pending approval requests
        
        # Create quarantine directory if it doesn't exist
        os.makedirs(self.quarantine_dir, exist_ok=True)
        
        # Load default policies and role configurations
        self._load_default_policies()
        self._load_default_role_policies()
        
    def _load_default_role_policies(self):
        
        # IT Department - Full access with monitoring
        it_policy = RolePolicy(Department.IT)
        it_policy.allowed_actions = {"read", "write", "delete", "execute", "admin"}
        it_policy.file_size_limit = 0  # Unlimited
        it_policy.can_use_removable_media = True
        it_policy.can_send_email = True
        it_policy.can_print = True
        it_policy.requires_approval = False
        self.role_policies[Department.IT] = it_policy
        
        # HR Department - Restricted access to HR files only
        hr_policy = RolePolicy(Department.HR)
        hr_policy.allowed_actions = {"read", "write"}
        hr_policy.allowed_paths = {"/hr", "/employees", "/payroll"}
        hr_policy.denied_paths = {"/finance", "/it", "/sales"}
        hr_policy.file_size_limit = 50 * 1024 * 1024  # 50MB
        hr_policy.allowed_file_types = {".pdf", ".docx", ".xlsx", ".txt"}
        hr_policy.can_use_removable_media = False
        hr_policy.can_send_email = True
        hr_policy.can_print = True
        hr_policy.requires_approval = True  # Sensitive HR data
        self.role_policies[Department.HR] = hr_policy
        
        # Finance Department - High security with approval requirements
        finance_policy = RolePolicy(Department.FINANCE)
        finance_policy.allowed_actions = {"read", "write"}
        finance_policy.allowed_paths = {"/finance", "/accounting", "/reports"}
        finance_policy.denied_paths = {"/hr", "/it"}
        finance_policy.file_size_limit = 100 * 1024 * 1024  # 100MB
        finance_policy.allowed_file_types = {".xlsx", ".pdf", ".csv", ".txt"}
        finance_policy.can_use_removable_media = False  # No USB drives
        finance_policy.can_send_email = True
        finance_policy.can_print = True
        finance_policy.requires_approval = True
        finance_policy.max_daily_operations = 500
        self.role_policies[Department.FINANCE] = finance_policy
        
        # Sales Department - Moderate access
        sales_policy = RolePolicy(Department.SALES)
        sales_policy.allowed_actions = {"read", "write"}
        sales_policy.allowed_paths = {"/sales", "/customers", "/contracts"}
        sales_policy.file_size_limit = 25 * 1024 * 1024  # 25MB
        sales_policy.allowed_file_types = {".pdf", ".docx", ".xlsx", ".pptx"}
        sales_policy.can_use_removable_media = True
        sales_policy.can_send_email = True
        sales_policy.can_print = True
        sales_policy.requires_approval = False
        self.role_policies[Department.SALES] = sales_policy
        
        # Marketing Department - Creative content access
        marketing_policy = RolePolicy(Department.MARKETING)
        marketing_policy.allowed_actions = {"read", "write"}
        marketing_policy.allowed_paths = {"/marketing", "/campaigns", "/assets"}
        marketing_policy.file_size_limit = 500 * 1024 * 1024  # 500MB (large media files)
        marketing_policy.allowed_file_types = {".pdf", ".docx", ".pptx", ".jpg", ".png", ".mp4", ".ai", ".psd"}
        marketing_policy.can_use_removable_media = True
        marketing_policy.can_send_email = True
        marketing_policy.can_print = True
        marketing_policy.requires_approval = False
        self.role_policies[Department.MARKETING] = marketing_policy
        
        # Executive - High privileges with monitoring
        executive_policy = RolePolicy(Department.EXECUTIVE)
        executive_policy.allowed_actions = {"read", "write", "delete"}
        executive_policy.file_size_limit = 0  # Unlimited
        executive_policy.can_use_removable_media = True
        executive_policy.can_send_email = True
        executive_policy.can_print = True
        executive_policy.requires_approval = False
        self.role_policies[Department.EXECUTIVE] = executive_policy
        
        # Developer - Code and development access
        developer_policy = RolePolicy(Department.DEVELOPER)
        developer_policy.allowed_actions = {"read", "write", "execute"}
        developer_policy.allowed_paths = {"/projects", "/code", "/dev", "/staging"}
        developer_policy.denied_paths = {"/hr", "/finance", "/production"}
        developer_policy.file_size_limit = 0  # Unlimited
        developer_policy.allowed_file_types = {".py", ".js", ".java", ".cpp", ".h", ".json", ".xml", ".yml", ".md", ".txt"}
        developer_policy.can_use_removable_media = True
        developer_policy.can_send_email = True
        developer_policy.can_print = True
        developer_policy.requires_approval = False
        self.role_policies[Department.DEVELOPER] = developer_policy
        
        # Admin - Full administrative access
        admin_policy = RolePolicy(Department.ADMIN)
        admin_policy.allowed_actions = {"read", "write", "delete", "execute", "admin"}
        admin_policy.file_size_limit = 0  # Unlimited
        admin_policy.can_use_removable_media = True
        admin_policy.can_send_email = True
        admin_policy.can_print = True
        admin_policy.requires_approval = False
        self.role_policies[Department.ADMIN] = admin_policy
        
        # Guest - Minimal read-only access
        guest_policy = RolePolicy(Department.GUEST)
        guest_policy.allowed_actions = {"read"}
        guest_policy.allowed_paths = {"/public", "/shared"}
        guest_policy.denied_paths = {"/hr", "/finance", "/it", "/sales", "/private"}
        guest_policy.file_size_limit = 10 * 1024 * 1024  # 10MB
        guest_policy.allowed_file_types = {".pdf", ".txt", ".jpg", ".png"}
        guest_policy.can_use_removable_media = False
        guest_policy.can_send_email = False
        guest_policy.can_print = True
        guest_policy.requires_approval = True
        guest_policy.max_daily_operations = 50
        self.role_policies[Department.GUEST] = guest_policy
        
        self.logger.info(f"Loaded {len(self.role_policies)} default role policies")

    def _load_default_policies(self):
        
        # Policy 1: Sensitive File Access Control
        sensitive_policy = SecurityPolicy(
            name="sensitive_file_access",
            description="Control access to sensitive files with PII/financial data",
            level=PolicyLevel.CRITICAL,
            enabled=True
        )
        sensitive_policy.add_condition("sensitivity_level", ConditionOperator.EQUALS, "high")
        sensitive_policy.add_action(PolicyAction.ALERT)
        sensitive_policy.add_action(PolicyAction.LOG)
        sensitive_policy.add_action(PolicyAction.QUARANTINE)
        sensitive_policy.priority = 100
        sensitive_policy.roles = [Department.ADMIN, Department.IT]  # Only IT and Admin can access
        self.policies["sensitive_file_access"] = sensitive_policy
        
        # Policy 2: Large File Transfer Control
        large_file_policy = SecurityPolicy(
            name="large_file_transfer",
            description="Block or alert on large file transfers",
            level=PolicyLevel.HIGH,
            enabled=True
        )
        large_file_policy.add_condition("file_size", ConditionOperator.GREATER_THAN, 100 * 1024 * 1024)  # 100MB
        large_file_policy.add_action(PolicyAction.ALERT)
        large_file_policy.add_action(PolicyAction.APPROVE)  # Require approval
        large_file_policy.priority = 90
        self.policies["large_file_transfer"] = large_file_policy
        
        # Policy 3: External Drive Access
        external_drive_policy = SecurityPolicy(
            name="external_drive_access",
            description="Control access to external/removable drives",
            level=PolicyLevel.HIGH,
            enabled=True
        )
        external_drive_policy.add_condition("device_type", ConditionOperator.EQUALS, "removable")
        external_drive_policy.add_action(PolicyAction.BLOCK)
        external_drive_policy.add_action(PolicyAction.ALERT)
        external_drive_policy.priority = 95
        external_drive_policy.roles = [Department.HR, Department.FINANCE]  # Block for HR and Finance
        self.policies["external_drive_access"] = external_drive_policy
        
        # Policy 4: Email Attachment Control
        email_policy = SecurityPolicy(
            name="email_attachment_control",
            description="Control email attachments and content",
            level=PolicyLevel.MEDIUM,
            enabled=True
        )
        email_policy.add_condition("has_attachments", ConditionOperator.EQUALS, True)
        email_policy.add_condition("attachment_size", ConditionOperator.GREATER_THAN, 10 * 1024 * 1024)  # 10MB
        email_policy.add_action(PolicyAction.ALERT)
        email_policy.add_action(PolicyAction.LOG)
        email_policy.priority = 70
        self.policies["email_attachment_control"] = email_policy
        
        # Policy 5: Suspicious File Type Block
        suspicious_file_policy = SecurityPolicy(
            name="suspicious_file_types",
            description="Block suspicious or executable file types",
            level=PolicyLevel.HIGH,
            enabled=True
        )
        suspicious_file_policy.add_condition("file_extension", ConditionOperator.IN, 
                                            [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".dll", ".scr"])
        suspicious_file_policy.add_action(PolicyAction.BLOCK)
        suspicious_file_policy.add_action(PolicyAction.QUARANTINE)
        suspicious_file_policy.add_action(PolicyAction.ALERT)
        suspicious_file_policy.priority = 100
        self.policies["suspicious_file_types"] = suspicious_file_policy
        
        # Policy 6: After Hours Access
        after_hours_policy = SecurityPolicy(
            name="after_hours_access",
            description="Monitor and control after-hours file access",
            level=PolicyLevel.MEDIUM,
            enabled=True
        )
        after_hours_policy.add_condition("is_business_hours", ConditionOperator.EQUALS, False)
        after_hours_policy.add_condition("sensitivity_level", ConditionOperator.IN, ["high", "critical"])
        after_hours_policy.add_action(PolicyAction.ALERT)
        after_hours_policy.add_action(PolicyAction.LOG)
        after_hours_policy.priority = 60
        self.policies["after_hours_access"] = after_hours_policy
        
        # Policy 7: Data Exfiltration Prevention
        exfiltration_policy = SecurityPolicy(
            name="data_exfiltration_prevention",
            description="Detect and prevent potential data exfiltration",
            level=PolicyLevel.CRITICAL,
            enabled=True
        )
        exfiltration_policy.add_condition("anomaly_detected", ConditionOperator.EQUALS, True)
        exfiltration_policy.add_condition("risk_score", ConditionOperator.GREATER_THAN, 70)
        exfiltration_policy.add_action(PolicyAction.BLOCK)
        exfiltration_policy.add_action(PolicyAction.ALERT)
        exfiltration_policy.add_action(PolicyAction.QUARANTINE)
        exfiltration_policy.priority = 100
        self.policies["data_exfiltration_prevention"] = exfiltration_policy
        
        # Policy 8: PII Detection and Protection
        pii_policy = SecurityPolicy(
            name="pii_protection",
            description="Protect files containing PII (SSN, credit cards, etc.)",
            level=PolicyLevel.CRITICAL,
            enabled=True
        )
        pii_policy.add_condition("contains_pii", ConditionOperator.EQUALS, True)
        pii_policy.add_action(PolicyAction.ALERT)
        pii_policy.add_action(PolicyAction.LOG)
        pii_policy.add_action(PolicyAction.APPROVE)  # Require approval for PII access
        pii_policy.priority = 100
        self.policies["pii_protection"] = pii_policy
        
        self.logger.info(f"Loaded {len(self.policies)} default security policies")


    # ==================== Policy Management Methods ====================
    
    def add_policy(self, policy: SecurityPolicy, created_by: str = "admin"):
        policy.created_by = created_by
        policy.created_at = datetime.now()
        policy.updated_at = datetime.now()
        self.policies[policy.name] = policy
        self.logger.info(f"Added new policy: {policy.name} by {created_by}")
        return True

    def update_policy(self, policy_name: str, updates: Dict, updated_by: str = "admin") -> bool:
        if policy_name not in self.policies:
            self.logger.warning(f"Policy {policy_name} not found")
            return False
        
        policy = self.policies[policy_name]
        
        # Update allowed fields
        if "description" in updates:
            policy.description = updates["description"]
        if "level" in updates:
            policy.level = PolicyLevel(updates["level"])
        if "enabled" in updates:
            policy.enabled = updates["enabled"]
        if "priority" in updates:
            policy.priority = updates["priority"]
        if "actions" in updates:
            policy.actions = [PolicyAction(a) for a in updates["actions"]]
        
        policy.updated_at = datetime.now()
        self.logger.info(f"Updated policy: {policy_name} by {updated_by}")
        return True

    def remove_policy(self, policy_name: str, removed_by: str = "admin") -> bool:
        if policy_name in self.policies:
            del self.policies[policy_name]
            self.logger.info(f"Removed policy: {policy_name} by {removed_by}")
            return True
        return False
    
    def enable_policy(self, policy_name: str) -> bool:
        if policy_name in self.policies:
            self.policies[policy_name].enabled = True
            self.logger.info(f"Enabled policy: {policy_name}")
            return True
        return False
    
    def disable_policy(self, policy_name: str) -> bool:
        if policy_name in self.policies:
            self.policies[policy_name].enabled = False
            self.logger.info(f"Disabled policy: {policy_name}")
            return True
        return False
    
    def get_policy(self, policy_name: str) -> Optional[SecurityPolicy]:
        return self.policies.get(policy_name)
    
    def list_policies(self, enabled_only: bool = False) -> List[SecurityPolicy]:
        policies = list(self.policies.values())
        if enabled_only:
            policies = [p for p in policies if p.enabled]
        # Sort by priority (highest first)
        return sorted(policies, key=lambda p: p.priority, reverse=True)
    
    # ==================== Role-Based Policy Methods ====================
    
    def add_role_policy(self, department: Department, policy: RolePolicy):
        self.role_policies[department] = policy
        self.logger.info(f"Added/updated role policy for {department.value}")
    
    def get_role_policy(self, department: Department) -> Optional[RolePolicy]:
        return self.role_policies.get(department)
    
    def update_role_policy(self, department: Department, updates: Dict) -> bool:
        if department not in self.role_policies:
            self.logger.warning(f"Role policy for {department.value} not found")
            return False
        
        policy = self.role_policies[department]
        
        # Update allowed fields
        if "file_size_limit" in updates:
            policy.file_size_limit = updates["file_size_limit"]
        if "can_use_removable_media" in updates:
            policy.can_use_removable_media = updates["can_use_removable_media"]
        if "can_send_email" in updates:
            policy.can_send_email = updates["can_send_email"]
        if "can_print" in updates:
            policy.can_print = updates["can_print"]
        if "requires_approval" in updates:
            policy.requires_approval = updates["requires_approval"]
        if "allowed_file_types" in updates:
            policy.allowed_file_types = set(updates["allowed_file_types"])
        if "denied_file_types" in updates:
            policy.denied_file_types = set(updates["denied_file_types"])
        
        self.logger.info(f"Updated role policy for {department.value}")
        return True
    
    def check_role_permission(self, department: Department, action: str, context: Dict) -> bool:
        role_policy = self.role_policies.get(department)
        if not role_policy:
            self.logger.warning(f"No role policy found for {department.value}")
            return False
        
        # Check if action is explicitly denied
        if action in role_policy.denied_actions:
            return False
        
        # Check if action is allowed
        if role_policy.allowed_actions and action not in role_policy.allowed_actions:
            return False
        
        # Check file size limit
        if "file_size" in context and role_policy.file_size_limit > 0:
            if context["file_size"] > role_policy.file_size_limit:
                return False
        
        # Check file type restrictions
        if "file_extension" in context:
            ext = context["file_extension"].lower()
            if role_policy.denied_file_types and ext in role_policy.denied_file_types:
                return False
            if role_policy.allowed_file_types and ext not in role_policy.allowed_file_types:
                return False
        
        # Check path restrictions
        if "file_path" in context:
            path = context["file_path"].lower()
            
            # Check denied paths first
            if role_policy.denied_paths:
                for denied_path in role_policy.denied_paths:
                    if denied_path.lower() in path:
                        return False
            
            # Check allowed paths
            if role_policy.allowed_paths:
                allowed = any(allowed_path.lower() in path for allowed_path in role_policy.allowed_paths)
                if not allowed:
                    return False
        
        # Check removable media permission
        if context.get("is_removable_media") and not role_policy.can_use_removable_media:
            return False
        
        # Check email permission
        if context.get("is_email") and not role_policy.can_send_email:
            return False
        
        # Check print permission
        if context.get("is_print") and not role_policy.can_print:
            return False
        
        return True
    
    # ==================== Policy Evaluation and Enforcement ====================

    def evaluate_policy(self, policy_name: str, context: Dict, department: Optional[Department] = None) -> List[PolicyAction]:
        try:
            policy = self.policies.get(policy_name)
            if not policy or not policy.enabled:
                return []
            
            # Check if policy applies to this role
            if department and not policy.applies_to_role(department):
                return []
            
            # Evaluate conditions
            if not policy.evaluate_conditions(context):
                return []
            
            return policy.actions

        except Exception as e:
            self.logger.error(f"Error evaluating policy {policy_name}: {str(e)}")
            return []
    
    def evaluate_all_policies(self, context: Dict, department: Optional[Department] = None) -> Dict[str, List[PolicyAction]]:
        results = {}
        
        # Get all enabled policies sorted by priority
        policies = self.list_policies(enabled_only=True)
        
        for policy in policies:
            actions = self.evaluate_policy(policy.name, context, department)
            if actions:
                results[policy.name] = actions
        
        return results

    def enforce_policy(self, policy_name: str, context: Dict, department: Optional[Department] = None) -> Dict[str, Any]:
        try:
            actions = self.evaluate_policy(policy_name, context, department)
            
            result = {
                "policy_name": policy_name,
                "timestamp": datetime.now().isoformat(),
                "context": context,
                "department": department.value if department else None,
                "actions_taken": [],
                "blocked": False,
                "requires_approval": False
            }
            
            for action in actions:
                if action == PolicyAction.BLOCK:
                    self._block_action(context)
                    result["actions_taken"].append("blocked")
                    result["blocked"] = True
                    
                elif action == PolicyAction.ALERT:
                    self._alert_action(context, policy_name)
                    result["actions_taken"].append("alert")
                    
                elif action == PolicyAction.QUARANTINE:
                    quarantine_path = self._quarantine_action(context)
                    result["actions_taken"].append("quarantined")
                    result["quarantine_path"] = quarantine_path
                    
                elif action == PolicyAction.LOG:
                    self._log_action(context, policy_name)
                    result["actions_taken"].append("logged")
                    
                elif action == PolicyAction.APPROVE:
                    approval_id = self._request_approval(context, policy_name, department)
                    result["actions_taken"].append("approval_required")
                    result["requires_approval"] = True
                    result["approval_id"] = approval_id
            
            # Add to policy history
            self.policy_history.append(result)
            
            return result
            
        except Exception as e:
            self.logger.error(f"Error enforcing policy {policy_name}: {str(e)}")
            return {
                "policy_name": policy_name,
                "error": str(e),
                "blocked": False
            }
    
    def enforce_all_policies(self, context: Dict, department: Optional[Department] = None) -> List[Dict]:
        results = []
        policy_actions = self.evaluate_all_policies(context, department)
        
        for policy_name, actions in policy_actions.items():
            if actions:
                result = self.enforce_policy(policy_name, context, department)
                results.append(result)
        
        return results


    # ==================== Action Implementation Methods ====================

    def _block_action(self, context: Dict):
        try:
            self.logger.warning(f"🚫 BLOCKED: {context.get('action', 'unknown')} on {context.get('file_path', 'unknown')}")
            
            # Additional blocking logic can be implemented here
            # For example: terminate process, deny file access, etc.
            
        except Exception as e:
            self.logger.error(f"Error in block action: {str(e)}")

    def _alert_action(self, context: Dict, policy_name: str = "unknown"):
        try:
            alert = {
                "timestamp": datetime.now().isoformat(),
                "policy": policy_name,
                "severity": context.get("severity", "medium"),
                "message": f"Security policy triggered: {policy_name}",
                "user": context.get("user", "unknown"),
                "file_path": context.get("file_path", "unknown"),
                "action": context.get("action", "unknown"),
                "details": context
            }
            
            self.logger.warning(f"🚨 ALERT: {alert['message']} - User: {alert['user']}, File: {alert['file_path']}")
            
            # Store alert for dashboard display
            # This could be sent to monitoring systems, email, etc.
            
        except Exception as e:
            self.logger.error(f"Error in alert action: {str(e)}")

    def _quarantine_action(self, context: Dict) -> Optional[str]:
        try:
            file_path = context.get("file_path")
            if not file_path or not os.path.exists(file_path):
                self.logger.warning(f"Cannot quarantine: file not found - {file_path}")
                return None
            
            # Create quarantine subdirectory with timestamp
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            quarantine_subdir = os.path.join(self.quarantine_dir, timestamp)
            os.makedirs(quarantine_subdir, exist_ok=True)
            
            # Generate quarantine file path
            file_name = os.path.basename(file_path)
            quarantine_path = os.path.join(quarantine_subdir, file_name)
            
            # Move file to quarantine
            shutil.move(file_path, quarantine_path)
            
            # Create metadata file
            metadata = {
                "original_path": file_path,
                "quarantined_at": datetime.now().isoformat(),
                "reason": context.get("reason", "Policy violation"),
                "user": context.get("user", "unknown"),
                "policy": context.get("policy", "unknown"),
                "context": context
            }
            
            metadata_path = quarantine_path + ".metadata.json"
            with open(metadata_path, 'w') as f:
                json.dump(metadata, f, indent=2)
            
            self.logger.warning(f"🔒 QUARANTINED: {file_path} -> {quarantine_path}")
            return quarantine_path
            
        except Exception as e:
            self.logger.error(f"Error in quarantine action: {str(e)}")
            return None

    def _log_action(self, context: Dict, policy_name: str = "unknown"):
        try:
            log_entry = {
                "timestamp": datetime.now().isoformat(),
                "policy": policy_name,
                "user": context.get("user", "unknown"),
                "action": context.get("action", "unknown"),
                "file_path": context.get("file_path", "unknown"),
                "result": context.get("result", "unknown"),
                "details": context
            }
            
            self.logger.info(f"📝 LOGGED: Policy {policy_name} - User: {log_entry['user']}, Action: {log_entry['action']}")
            
            # Could write to separate audit log file
            
        except Exception as e:
            self.logger.error(f"Error in log action: {str(e)}")
    
    def _request_approval(self, context: Dict, policy_name: str, department: Optional[Department] = None) -> str:
        try:
            approval_id = f"APR-{datetime.now().strftime('%Y%m%d%H%M%S')}"
            
            approval_request = {
                "id": approval_id,
                "timestamp": datetime.now().isoformat(),
                "policy": policy_name,
                "user": context.get("user", "unknown"),
                "department": department.value if department else "unknown",
                "action": context.get("action", "unknown"),
                "file_path": context.get("file_path", "unknown"),
                "reason": f"Approval required by policy: {policy_name}",
                "status": "pending",
                "context": context
            }
            
            self.approval_queue.append(approval_request)
            
            self.logger.info(f"✋ APPROVAL REQUIRED: {approval_id} - User: {approval_request['user']}, File: {approval_request['file_path']}")
            
            return approval_id
            
        except Exception as e:
            self.logger.error(f"Error in approval request: {str(e)}")
            return ""
    
    # ==================== Approval Management ====================
    
    def get_pending_approvals(self) -> List[Dict]:
        return [req for req in self.approval_queue if req["status"] == "pending"]
    
    def approve_request(self, approval_id: str, approved_by: str = "admin") -> bool:
        for request in self.approval_queue:
            if request["id"] == approval_id and request["status"] == "pending":
                request["status"] = "approved"
                request["approved_by"] = approved_by
                request["approved_at"] = datetime.now().isoformat()
                self.logger.info(f"✅ APPROVED: {approval_id} by {approved_by}")
                return True
        return False
    
    def deny_request(self, approval_id: str, denied_by: str = "admin", reason: str = "") -> bool:
        for request in self.approval_queue:
            if request["id"] == approval_id and request["status"] == "pending":
                request["status"] = "denied"
                request["denied_by"] = denied_by
                request["denied_at"] = datetime.now().isoformat()
                request["denial_reason"] = reason
                self.logger.info(f"❌ DENIED: {approval_id} by {denied_by}")
                return True
        return False
    
    # ==================== Quarantine Management ====================
    
    def list_quarantined_files(self) -> List[Dict]:
        quarantined_files = []
        
        try:
            if not os.path.exists(self.quarantine_dir):
                return quarantined_files
            
            for root, dirs, files in os.walk(self.quarantine_dir):
                for file in files:
                    if file.endswith(".metadata.json"):
                        metadata_path = os.path.join(root, file)
                        with open(metadata_path, 'r') as f:
                            metadata = json.load(f)
                            quarantined_files.append(metadata)
        
        except Exception as e:
            self.logger.error(f"Error listing quarantined files: {str(e)}")
        
        return quarantined_files
    
    def restore_quarantined_file(self, quarantine_path: str, restore_to: Optional[str] = None) -> bool:
        try:
            if not os.path.exists(quarantine_path):
                self.logger.warning(f"Quarantined file not found: {quarantine_path}")
                return False
            
            # Read metadata
            metadata_path = quarantine_path + ".metadata.json"
            if os.path.exists(metadata_path):
                with open(metadata_path, 'r') as f:
                    metadata = json.load(f)
                    original_path = metadata.get("original_path")
            else:
                original_path = None
            
            # Determine restore location
            if restore_to:
                target_path = restore_to
            elif original_path:
                target_path = original_path
            else:
                self.logger.warning("Cannot determine restore location")
                return False
            
            # Restore file
            os.makedirs(os.path.dirname(target_path), exist_ok=True)
            shutil.move(quarantine_path, target_path)
            
            # Remove metadata file
            if os.path.exists(metadata_path):
                os.remove(metadata_path)
            
            self.logger.info(f"🔓 RESTORED: {quarantine_path} -> {target_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error restoring quarantined file: {str(e)}")
            return False
    
    def delete_quarantined_file(self, quarantine_path: str) -> bool:
        try:
            if os.path.exists(quarantine_path):
                os.remove(quarantine_path)
                
                # Remove metadata file
                metadata_path = quarantine_path + ".metadata.json"
                if os.path.exists(metadata_path):
                    os.remove(metadata_path)
                
                self.logger.info(f"🗑️ DELETED: {quarantine_path}")
                return True
            return False
            
        except Exception as e:
            self.logger.error(f"Error deleting quarantined file: {str(e)}")
            return False
    
    # ==================== Reporting and History ====================
    
    def get_policy_history(self, limit: int = 100) -> List[Dict]:
        return self.policy_history[-limit:]
    
    def get_policy_statistics(self) -> Dict:
        stats = {
            "total_enforcements": len(self.policy_history),
            "actions_by_type": {},
            "policies_triggered": {},
            "departments": {},
            "blocked_count": 0,
            "quarantined_count": 0,
            "approval_count": 0
        }
        
        for entry in self.policy_history:
            # Count actions
            for action in entry.get("actions_taken", []):
                stats["actions_by_type"][action] = stats["actions_by_type"].get(action, 0) + 1
            
            # Count policy triggers
            policy = entry.get("policy_name", "unknown")
            stats["policies_triggered"][policy] = stats["policies_triggered"].get(policy, 0) + 1
            
            # Count departments
            dept = entry.get("department", "unknown")
            stats["departments"][dept] = stats["departments"].get(dept, 0) + 1
            
            # Count specific actions
            if entry.get("blocked"):
                stats["blocked_count"] += 1
            if "quarantined" in entry.get("actions_taken", []):
                stats["quarantined_count"] += 1
            if entry.get("requires_approval"):
                stats["approval_count"] += 1
        
        return stats
    
    def export_policies_to_json(self, file_path: str) -> bool:
        try:
            export_data = {
                "exported_at": datetime.now().isoformat(),
                "policies": {},
                "role_policies": {}
            }
            
            # Export security policies
            for name, policy in self.policies.items():
                export_data["policies"][name] = {
                    "name": policy.name,
                    "description": policy.description,
                    "level": policy.level.value,
                    "enabled": policy.enabled,
                    "priority": policy.priority,
                    "actions": [a.value for a in policy.actions],
                    "roles": [r.value for r in policy.roles],
                    "all_conditions_required": policy.all_conditions_required
                }
            
            # Export role policies (simplified)
            for dept, role_policy in self.role_policies.items():
                export_data["role_policies"][dept.value] = {
                    "department": dept.value,
                    "file_size_limit": role_policy.file_size_limit,
                    "can_use_removable_media": role_policy.can_use_removable_media,
                    "can_send_email": role_policy.can_send_email,
                    "can_print": role_policy.can_print,
                    "requires_approval": role_policy.requires_approval,
                    "max_daily_operations": role_policy.max_daily_operations
                }
            
            with open(file_path, 'w') as f:
                json.dump(export_data, f, indent=2)
            
            self.logger.info(f"Exported policies to {file_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error exporting policies: {str(e)}")
            return False 
