from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime

class OrganisationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)

class AssetCreate(BaseModel):
    organisation_id: int
    asset_type: str = Field(default="domain", max_length=40)
    value: str = Field(min_length=1, max_length=255)
    criticality: int = Field(default=3, ge=1, le=5)
    notes: str = ""
    authorised: bool = False

class ObservationCreate(BaseModel):
    asset_id: int
    source: str
    event_type: str
    details: str = ""
    confidence: float = Field(default=1.0, ge=0, le=1)

class OrganisationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    created_at: datetime

class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    organisation_id: int
    asset_type: str
    value: str
    criticality: int
    notes: str
    authorised: bool
    created_at: datetime

class RelationshipCreate(BaseModel):
    organisation_id: int
    source_asset_id: int
    target_asset_id: int
    relation_type: str = Field(min_length=2, max_length=80)
    confidence: float = Field(default=0.5, ge=0, le=1)
    source: str = Field(default="analyst", max_length=160)
    evidence_ref: str = Field(default="", max_length=500)

class RelationshipClose(BaseModel):
    valid_until: datetime | None = None

class EvidenceCreate(BaseModel):
    organisation_id: int
    asset_id: int | None = None
    evidence_type: str = Field(min_length=2, max_length=80)
    source: str = Field(min_length=2, max_length=300)
    source_uri: str = Field(default="", max_length=1000)
    content: str = Field(default="", max_length=20000)
    confidence: float = Field(default=0.5, ge=0, le=1)

class SoftwareComponentCreate(BaseModel):
    asset_id: int
    cpe23: str = Field(min_length=15, max_length=1000)
    version: str = Field(default="", max_length=200)
    source: str = Field(default="analyst", max_length=200)
    evidence_ref: str = Field(default="", max_length=500)
    confidence: float = Field(default=0.5, ge=0, le=1)

class VulnerabilityCPECriterionCreate(BaseModel):
    affected_cpe23: str = Field(min_length=15, max_length=1000)
    version_start_including: str | None = Field(default=None, max_length=100)
    version_start_excluding: str | None = Field(default=None, max_length=100)
    version_end_including: str | None = Field(default=None, max_length=100)
    version_end_excluding: str | None = Field(default=None, max_length=100)
    source: str = Field(min_length=2, max_length=300)
    source_uri: str = Field(default="", max_length=1000)
    evidence_ref: str = Field(default="", max_length=500)
    confidence: float = Field(default=0.7, ge=0, le=1)
