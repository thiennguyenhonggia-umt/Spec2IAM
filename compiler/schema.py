from pydantic import BaseModel, Field, field_validator
from typing import Literal, Optional

class SecurityConditionConstraint(BaseModel):
    condition_type: Literal["VpcOnly", "PrincipalTagMatch", "ViaServiceOnly", "HttpsOnly", "None"] = "None"
    expected_value: Optional[str] = Field(default=None)

    @field_validator("condition_type", mode="before")
    @classmethod
    def normalize_null_condition(cls, v):
        if v is None or str(v).strip() == "" or str(v).lower() == "null":
            return "None"
        return v

class ArchitecturalIntent(BaseModel):
    subject_component: str
    service: str
    operation_type: Literal["Read", "Write", "List", "Tagging", "Permissions management"]
    semantic_action_hint: str
    target_resource_name: str
    target_resource_type: str
    security_constraint: SecurityConditionConstraint = Field(default_factory=SecurityConditionConstraint)

class SpecIntentGraph(BaseModel):
    project_slug: str
    intents: list[ArchitecturalIntent]
