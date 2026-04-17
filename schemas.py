from pydantic import BaseModel,Field,field_validator

import datetime

import uuid

from typing import Any, Dict, List,Optional,Tuple,Union

import re

class AuditLogEntries(BaseModel):
    instance_id: Optional[uuid.UUID]=None
    id: uuid.UUID
    payload: Optional[Dict]=None
    created_at: Optional[datetime.time]=None
    ip_address: str


class ReadAuditLogEntries(BaseModel):
    instance_id: Optional[uuid.UUID]=None
    id: uuid.UUID
    payload: Optional[Dict]=None
    created_at: Optional[datetime.time]=None
    ip_address: str
    class Config:
        from_attributes = True


class CustomOauthProviders(BaseModel):
    id: uuid.UUID
    provider_type: str
    identifier: str
    name: str
    client_id: str
    client_secret: str
    acceptable_client_ids: Any
    scopes: Any
    pkce_enabled: bool
    attribute_mapping: Dict
    authorization_params: Dict
    enabled: bool
    email_optional: bool
    issuer: Optional[str]=None
    discovery_url: Optional[str]=None
    skip_nonce_check: bool
    cached_discovery: Optional[Dict]=None
    discovery_cached_at: Optional[datetime.time]=None
    authorization_url: Optional[str]=None
    token_url: Optional[str]=None
    userinfo_url: Optional[str]=None
    jwks_uri: Optional[str]=None
    created_at: datetime.time
    updated_at: datetime.time


class ReadCustomOauthProviders(BaseModel):
    id: uuid.UUID
    provider_type: str
    identifier: str
    name: str
    client_id: str
    client_secret: str
    acceptable_client_ids: Any
    scopes: Any
    pkce_enabled: bool
    attribute_mapping: Dict
    authorization_params: Dict
    enabled: bool
    email_optional: bool
    issuer: Optional[str]=None
    discovery_url: Optional[str]=None
    skip_nonce_check: bool
    cached_discovery: Optional[Dict]=None
    discovery_cached_at: Optional[datetime.time]=None
    authorization_url: Optional[str]=None
    token_url: Optional[str]=None
    userinfo_url: Optional[str]=None
    jwks_uri: Optional[str]=None
    created_at: datetime.time
    updated_at: datetime.time
    class Config:
        from_attributes = True


class FlowState(BaseModel):
    id: uuid.UUID
    user_id: Optional[uuid.UUID]=None
    auth_code: Optional[str]=None
    code_challenge_method: Optional[str]=None
    code_challenge: Optional[str]=None
    provider_type: str
    provider_access_token: Optional[str]=None
    provider_refresh_token: Optional[str]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    authentication_method: str
    auth_code_issued_at: Optional[datetime.time]=None
    invite_token: Optional[str]=None
    referrer: Optional[str]=None
    oauth_client_state_id: Optional[uuid.UUID]=None
    linking_target_id: Optional[uuid.UUID]=None
    email_optional: bool


class ReadFlowState(BaseModel):
    id: uuid.UUID
    user_id: Optional[uuid.UUID]=None
    auth_code: Optional[str]=None
    code_challenge_method: Optional[str]=None
    code_challenge: Optional[str]=None
    provider_type: str
    provider_access_token: Optional[str]=None
    provider_refresh_token: Optional[str]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    authentication_method: str
    auth_code_issued_at: Optional[datetime.time]=None
    invite_token: Optional[str]=None
    referrer: Optional[str]=None
    oauth_client_state_id: Optional[uuid.UUID]=None
    linking_target_id: Optional[uuid.UUID]=None
    email_optional: bool
    class Config:
        from_attributes = True


class Identities(BaseModel):
    provider_id: str
    user_id: uuid.UUID
    identity_data: Dict
    provider: str
    last_sign_in_at: Optional[datetime.time]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    email: Optional[str]=None
    id: uuid.UUID


class ReadIdentities(BaseModel):
    provider_id: str
    user_id: uuid.UUID
    identity_data: Dict
    provider: str
    last_sign_in_at: Optional[datetime.time]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    email: Optional[str]=None
    id: uuid.UUID
    class Config:
        from_attributes = True


class Instances(BaseModel):
    id: uuid.UUID
    uuid: Optional[uuid.UUID]=None
    raw_base_config: Optional[str]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None


class ReadInstances(BaseModel):
    id: uuid.UUID
    uuid: Optional[uuid.UUID]=None
    raw_base_config: Optional[str]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    class Config:
        from_attributes = True


class MfaAmrClaims(BaseModel):
    session_id: uuid.UUID
    created_at: datetime.time
    updated_at: datetime.time
    authentication_method: str
    id: uuid.UUID


class ReadMfaAmrClaims(BaseModel):
    session_id: uuid.UUID
    created_at: datetime.time
    updated_at: datetime.time
    authentication_method: str
    id: uuid.UUID
    class Config:
        from_attributes = True


class MfaChallenges(BaseModel):
    id: uuid.UUID
    factor_id: uuid.UUID
    created_at: datetime.time
    verified_at: Optional[datetime.time]=None
    ip_address: str
    otp_code: Optional[str]=None
    web_authn_session_data: Optional[Dict]=None


class ReadMfaChallenges(BaseModel):
    id: uuid.UUID
    factor_id: uuid.UUID
    created_at: datetime.time
    verified_at: Optional[datetime.time]=None
    ip_address: str
    otp_code: Optional[str]=None
    web_authn_session_data: Optional[Dict]=None
    class Config:
        from_attributes = True


class MfaFactors(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    friendly_name: Optional[str]=None
    factor_type: str
    status: str
    created_at: datetime.time
    updated_at: datetime.time
    secret: Optional[str]=None
    phone: Optional[str]=None
    last_challenged_at: Optional[datetime.time]=None
    web_authn_credential: Optional[Dict]=None
    web_authn_aaguid: Optional[uuid.UUID]=None
    last_webauthn_challenge_data: Optional[Dict]=None


class ReadMfaFactors(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    friendly_name: Optional[str]=None
    factor_type: str
    status: str
    created_at: datetime.time
    updated_at: datetime.time
    secret: Optional[str]=None
    phone: Optional[str]=None
    last_challenged_at: Optional[datetime.time]=None
    web_authn_credential: Optional[Dict]=None
    web_authn_aaguid: Optional[uuid.UUID]=None
    last_webauthn_challenge_data: Optional[Dict]=None
    class Config:
        from_attributes = True


class OauthAuthorizations(BaseModel):
    id: uuid.UUID
    authorization_id: str
    client_id: uuid.UUID
    user_id: Optional[uuid.UUID]=None
    redirect_uri: str
    scope: str
    state: Optional[str]=None
    resource: Optional[str]=None
    code_challenge: Optional[str]=None
    code_challenge_method: Optional[str]=None
    response_type: str
    status: str
    authorization_code: Optional[str]=None
    created_at: datetime.time
    expires_at: datetime.time
    approved_at: Optional[datetime.time]=None
    nonce: Optional[str]=None


class ReadOauthAuthorizations(BaseModel):
    id: uuid.UUID
    authorization_id: str
    client_id: uuid.UUID
    user_id: Optional[uuid.UUID]=None
    redirect_uri: str
    scope: str
    state: Optional[str]=None
    resource: Optional[str]=None
    code_challenge: Optional[str]=None
    code_challenge_method: Optional[str]=None
    response_type: str
    status: str
    authorization_code: Optional[str]=None
    created_at: datetime.time
    expires_at: datetime.time
    approved_at: Optional[datetime.time]=None
    nonce: Optional[str]=None
    class Config:
        from_attributes = True


class OauthClientStates(BaseModel):
    id: uuid.UUID
    provider_type: str
    code_verifier: Optional[str]=None
    created_at: datetime.time


class ReadOauthClientStates(BaseModel):
    id: uuid.UUID
    provider_type: str
    code_verifier: Optional[str]=None
    created_at: datetime.time
    class Config:
        from_attributes = True


class OauthClients(BaseModel):
    id: uuid.UUID
    client_secret_hash: Optional[str]=None
    registration_type: str
    redirect_uris: str
    grant_types: str
    client_name: Optional[str]=None
    client_uri: Optional[str]=None
    logo_uri: Optional[str]=None
    created_at: datetime.time
    updated_at: datetime.time
    deleted_at: Optional[datetime.time]=None
    client_type: str
    token_endpoint_auth_method: str


class ReadOauthClients(BaseModel):
    id: uuid.UUID
    client_secret_hash: Optional[str]=None
    registration_type: str
    redirect_uris: str
    grant_types: str
    client_name: Optional[str]=None
    client_uri: Optional[str]=None
    logo_uri: Optional[str]=None
    created_at: datetime.time
    updated_at: datetime.time
    deleted_at: Optional[datetime.time]=None
    client_type: str
    token_endpoint_auth_method: str
    class Config:
        from_attributes = True


class OauthConsents(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    client_id: uuid.UUID
    scopes: str
    granted_at: datetime.time
    revoked_at: Optional[datetime.time]=None


class ReadOauthConsents(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    client_id: uuid.UUID
    scopes: str
    granted_at: datetime.time
    revoked_at: Optional[datetime.time]=None
    class Config:
        from_attributes = True


class OneTimeTokens(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    token_type: str
    token_hash: str
    relates_to: str
    created_at: datetime.time
    updated_at: datetime.time


class ReadOneTimeTokens(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    token_type: str
    token_hash: str
    relates_to: str
    created_at: datetime.time
    updated_at: datetime.time
    class Config:
        from_attributes = True


class RefreshTokens(BaseModel):
    instance_id: Optional[uuid.UUID]=None
    token: Optional[str]=None
    user_id: Optional[str]=None
    revoked: Optional[bool]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    parent: Optional[str]=None
    session_id: Optional[uuid.UUID]=None


class ReadRefreshTokens(BaseModel):
    instance_id: Optional[uuid.UUID]=None
    token: Optional[str]=None
    user_id: Optional[str]=None
    revoked: Optional[bool]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    parent: Optional[str]=None
    session_id: Optional[uuid.UUID]=None
    class Config:
        from_attributes = True


class SamlProviders(BaseModel):
    id: uuid.UUID
    sso_provider_id: uuid.UUID
    entity_id: str
    metadata_xml: str
    metadata_url: Optional[str]=None
    attribute_mapping: Optional[Dict]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    name_id_format: Optional[str]=None


class ReadSamlProviders(BaseModel):
    id: uuid.UUID
    sso_provider_id: uuid.UUID
    entity_id: str
    metadata_xml: str
    metadata_url: Optional[str]=None
    attribute_mapping: Optional[Dict]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    name_id_format: Optional[str]=None
    class Config:
        from_attributes = True


class SamlRelayStates(BaseModel):
    id: uuid.UUID
    sso_provider_id: uuid.UUID
    request_id: str
    for_email: Optional[str]=None
    redirect_to: Optional[str]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    flow_state_id: Optional[uuid.UUID]=None


class ReadSamlRelayStates(BaseModel):
    id: uuid.UUID
    sso_provider_id: uuid.UUID
    request_id: str
    for_email: Optional[str]=None
    redirect_to: Optional[str]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    flow_state_id: Optional[uuid.UUID]=None
    class Config:
        from_attributes = True


class SchemaMigrations(BaseModel):
    version: str


class ReadSchemaMigrations(BaseModel):
    version: str
    class Config:
        from_attributes = True


class Sessions(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    factor_id: Optional[uuid.UUID]=None
    aal: Optional[str]=None
    not_after: Optional[datetime.time]=None
    refreshed_at: Optional[datetime.time]=None
    user_agent: Optional[str]=None
    ip: Optional[str]=None
    tag: Optional[str]=None
    oauth_client_id: Optional[uuid.UUID]=None
    refresh_token_hmac_key: Optional[str]=None
    refresh_token_counter: Optional[Union[int, float]]=None
    scopes: Optional[str]=None


class ReadSessions(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    factor_id: Optional[uuid.UUID]=None
    aal: Optional[str]=None
    not_after: Optional[datetime.time]=None
    refreshed_at: Optional[datetime.time]=None
    user_agent: Optional[str]=None
    ip: Optional[str]=None
    tag: Optional[str]=None
    oauth_client_id: Optional[uuid.UUID]=None
    refresh_token_hmac_key: Optional[str]=None
    refresh_token_counter: Optional[Union[int, float]]=None
    scopes: Optional[str]=None
    class Config:
        from_attributes = True


class SsoDomains(BaseModel):
    id: uuid.UUID
    sso_provider_id: uuid.UUID
    domain: str
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None


class ReadSsoDomains(BaseModel):
    id: uuid.UUID
    sso_provider_id: uuid.UUID
    domain: str
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    class Config:
        from_attributes = True


class SsoProviders(BaseModel):
    id: uuid.UUID
    resource_id: Optional[str]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    disabled: Optional[bool]=None


class ReadSsoProviders(BaseModel):
    id: uuid.UUID
    resource_id: Optional[str]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    disabled: Optional[bool]=None
    class Config:
        from_attributes = True


class Users(BaseModel):
    instance_id: Optional[uuid.UUID]=None
    id: uuid.UUID
    aud: Optional[str]=None
    role: Optional[str]=None
    email: Optional[str]=None
    encrypted_password: Optional[str]=None
    email_confirmed_at: Optional[datetime.time]=None
    invited_at: Optional[datetime.time]=None
    confirmation_token: Optional[str]=None
    confirmation_sent_at: Optional[datetime.time]=None
    recovery_token: Optional[str]=None
    recovery_sent_at: Optional[datetime.time]=None
    email_change_token_new: Optional[str]=None
    email_change: Optional[str]=None
    email_change_sent_at: Optional[datetime.time]=None
    last_sign_in_at: Optional[datetime.time]=None
    raw_app_meta_data: Optional[Dict]=None
    raw_user_meta_data: Optional[Dict]=None
    is_super_admin: Optional[bool]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    phone: Optional[str]=None
    phone_confirmed_at: Optional[datetime.time]=None
    phone_change: Optional[str]=None
    phone_change_token: Optional[str]=None
    phone_change_sent_at: Optional[datetime.time]=None
    confirmed_at: Optional[datetime.time]=None
    email_change_token_current: Optional[str]=None
    email_change_confirm_status: Optional[Union[int, float]]=None
    banned_until: Optional[datetime.time]=None
    reauthentication_token: Optional[str]=None
    reauthentication_sent_at: Optional[datetime.time]=None
    is_sso_user: bool
    deleted_at: Optional[datetime.time]=None
    is_anonymous: bool


class ReadUsers(BaseModel):
    instance_id: Optional[uuid.UUID]=None
    id: uuid.UUID
    aud: Optional[str]=None
    role: Optional[str]=None
    email: Optional[str]=None
    encrypted_password: Optional[str]=None
    email_confirmed_at: Optional[datetime.time]=None
    invited_at: Optional[datetime.time]=None
    confirmation_token: Optional[str]=None
    confirmation_sent_at: Optional[datetime.time]=None
    recovery_token: Optional[str]=None
    recovery_sent_at: Optional[datetime.time]=None
    email_change_token_new: Optional[str]=None
    email_change: Optional[str]=None
    email_change_sent_at: Optional[datetime.time]=None
    last_sign_in_at: Optional[datetime.time]=None
    raw_app_meta_data: Optional[Dict]=None
    raw_user_meta_data: Optional[Dict]=None
    is_super_admin: Optional[bool]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    phone: Optional[str]=None
    phone_confirmed_at: Optional[datetime.time]=None
    phone_change: Optional[str]=None
    phone_change_token: Optional[str]=None
    phone_change_sent_at: Optional[datetime.time]=None
    confirmed_at: Optional[datetime.time]=None
    email_change_token_current: Optional[str]=None
    email_change_confirm_status: Optional[Union[int, float]]=None
    banned_until: Optional[datetime.time]=None
    reauthentication_token: Optional[str]=None
    reauthentication_sent_at: Optional[datetime.time]=None
    is_sso_user: bool
    deleted_at: Optional[datetime.time]=None
    is_anonymous: bool
    class Config:
        from_attributes = True


class WebauthnChallenges(BaseModel):
    id: uuid.UUID
    user_id: Optional[uuid.UUID]=None
    challenge_type: str
    session_data: Dict
    created_at: datetime.time
    expires_at: datetime.time


class ReadWebauthnChallenges(BaseModel):
    id: uuid.UUID
    user_id: Optional[uuid.UUID]=None
    challenge_type: str
    session_data: Dict
    created_at: datetime.time
    expires_at: datetime.time
    class Config:
        from_attributes = True


class WebauthnCredentials(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    credential_id: bytes
    public_key: bytes
    attestation_type: str
    aaguid: Optional[uuid.UUID]=None
    sign_count: int
    transports: Dict
    backup_eligible: bool
    backed_up: bool
    friendly_name: str
    created_at: datetime.time
    updated_at: datetime.time
    last_used_at: Optional[datetime.time]=None


class ReadWebauthnCredentials(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    credential_id: bytes
    public_key: bytes
    attestation_type: str
    aaguid: Optional[uuid.UUID]=None
    sign_count: int
    transports: Dict
    backup_eligible: bool
    backed_up: bool
    friendly_name: str
    created_at: datetime.time
    updated_at: datetime.time
    last_used_at: Optional[datetime.time]=None
    class Config:
        from_attributes = True


class Data(BaseModel):
    created_at: datetime.time
    house_name: Optional[str]=None
    apartment_number: Optional[Union[int, float]]=None


class ReadData(BaseModel):
    created_at: datetime.time
    house_name: Optional[str]=None
    apartment_number: Optional[Union[int, float]]=None
    class Config:
        from_attributes = True


class People(BaseModel):
    first_name: Optional[str]=None
    last_name: Optional[str]=None
    email: Optional[str]=None
    phone: Optional[str]=None


class ReadPeople(BaseModel):
    first_name: Optional[str]=None
    last_name: Optional[str]=None
    email: Optional[str]=None
    phone: Optional[str]=None
    class Config:
        from_attributes = True


class TestUser(BaseModel):
    created_at: datetime.time
    user_name: Optional[Union[int, float]]=None


class ReadTestUser(BaseModel):
    created_at: datetime.time
    user_name: Optional[Union[int, float]]=None
    class Config:
        from_attributes = True


class UserDetail(BaseModel):
    created_at: datetime.time


class ReadUserDetail(BaseModel):
    created_at: datetime.time
    class Config:
        from_attributes = True


class Messages(BaseModel):
    topic: str
    extension: str
    payload: Optional[Dict]=None
    event: Optional[str]=None
    private: Optional[bool]=None
    updated_at: datetime.time
    inserted_at: datetime.time
    id: uuid.UUID


class ReadMessages(BaseModel):
    topic: str
    extension: str
    payload: Optional[Dict]=None
    event: Optional[str]=None
    private: Optional[bool]=None
    updated_at: datetime.time
    inserted_at: datetime.time
    id: uuid.UUID
    class Config:
        from_attributes = True


class SchemaMigrations(BaseModel):
    version: int
    inserted_at: Optional[datetime.time]=None


class ReadSchemaMigrations(BaseModel):
    version: int
    inserted_at: Optional[datetime.time]=None
    class Config:
        from_attributes = True


class Subscription(BaseModel):
    subscription_id: uuid.UUID
    entity: Any
    filters: Any
    claims: Dict
    claims_role: Any
    created_at: datetime.time
    action_filter: Optional[str]=None


class ReadSubscription(BaseModel):
    subscription_id: uuid.UUID
    entity: Any
    filters: Any
    claims: Dict
    claims_role: Any
    created_at: datetime.time
    action_filter: Optional[str]=None
    class Config:
        from_attributes = True


class Buckets(BaseModel):
    id: str
    name: str
    owner: Optional[uuid.UUID]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    public: Optional[bool]=None
    avif_autodetection: Optional[bool]=None
    file_size_limit: Optional[Union[int, float]]=None
    allowed_mime_types: Optional[Any]=None
    owner_id: Optional[str]=None
    type: str


class ReadBuckets(BaseModel):
    id: str
    name: str
    owner: Optional[uuid.UUID]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    public: Optional[bool]=None
    avif_autodetection: Optional[bool]=None
    file_size_limit: Optional[Union[int, float]]=None
    allowed_mime_types: Optional[Any]=None
    owner_id: Optional[str]=None
    type: str
    class Config:
        from_attributes = True


class BucketsAnalytics(BaseModel):
    name: str
    type: str
    format: str
    created_at: datetime.time
    updated_at: datetime.time
    id: uuid.UUID
    deleted_at: Optional[datetime.time]=None


class ReadBucketsAnalytics(BaseModel):
    name: str
    type: str
    format: str
    created_at: datetime.time
    updated_at: datetime.time
    id: uuid.UUID
    deleted_at: Optional[datetime.time]=None
    class Config:
        from_attributes = True


class BucketsVectors(BaseModel):
    id: str
    type: str
    created_at: datetime.time
    updated_at: datetime.time


class ReadBucketsVectors(BaseModel):
    id: str
    type: str
    created_at: datetime.time
    updated_at: datetime.time
    class Config:
        from_attributes = True


class Migrations(BaseModel):
    id: int
    name: str
    hash: str
    executed_at: Optional[datetime.time]=None


class ReadMigrations(BaseModel):
    id: int
    name: str
    hash: str
    executed_at: Optional[datetime.time]=None
    class Config:
        from_attributes = True


class Objects(BaseModel):
    id: uuid.UUID
    bucket_id: Optional[str]=None
    name: Optional[str]=None
    owner: Optional[uuid.UUID]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    last_accessed_at: Optional[datetime.time]=None
    metadata: Optional[Dict]=None
    path_tokens: Optional[Any]=None
    version: Optional[str]=None
    owner_id: Optional[str]=None
    user_metadata: Optional[Dict]=None


class ReadObjects(BaseModel):
    id: uuid.UUID
    bucket_id: Optional[str]=None
    name: Optional[str]=None
    owner: Optional[uuid.UUID]=None
    created_at: Optional[datetime.time]=None
    updated_at: Optional[datetime.time]=None
    last_accessed_at: Optional[datetime.time]=None
    metadata: Optional[Dict]=None
    path_tokens: Optional[Any]=None
    version: Optional[str]=None
    owner_id: Optional[str]=None
    user_metadata: Optional[Dict]=None
    class Config:
        from_attributes = True


class S3MultipartUploads(BaseModel):
    id: str
    in_progress_size: int
    upload_signature: str
    bucket_id: str
    key: str
    version: str
    owner_id: Optional[str]=None
    created_at: datetime.time
    user_metadata: Optional[Dict]=None
    metadata: Optional[Dict]=None


class ReadS3MultipartUploads(BaseModel):
    id: str
    in_progress_size: int
    upload_signature: str
    bucket_id: str
    key: str
    version: str
    owner_id: Optional[str]=None
    created_at: datetime.time
    user_metadata: Optional[Dict]=None
    metadata: Optional[Dict]=None
    class Config:
        from_attributes = True


class S3MultipartUploadsParts(BaseModel):
    id: uuid.UUID
    upload_id: str
    size: int
    part_number: int
    bucket_id: str
    key: str
    etag: str
    owner_id: Optional[str]=None
    version: str
    created_at: datetime.time


class ReadS3MultipartUploadsParts(BaseModel):
    id: uuid.UUID
    upload_id: str
    size: int
    part_number: int
    bucket_id: str
    key: str
    etag: str
    owner_id: Optional[str]=None
    version: str
    created_at: datetime.time
    class Config:
        from_attributes = True


class VectorIndexes(BaseModel):
    id: str
    name: str
    bucket_id: str
    data_type: str
    dimension: int
    distance_metric: str
    metadata_configuration: Optional[Dict]=None
    created_at: datetime.time
    updated_at: datetime.time


class ReadVectorIndexes(BaseModel):
    id: str
    name: str
    bucket_id: str
    data_type: str
    dimension: int
    distance_metric: str
    metadata_configuration: Optional[Dict]=None
    created_at: datetime.time
    updated_at: datetime.time
    class Config:
        from_attributes = True


class Secrets(BaseModel):
    id: uuid.UUID
    name: Optional[str]=None
    description: str
    secret: str
    key_id: Optional[uuid.UUID]=None
    nonce: Optional[bytes]=None
    created_at: datetime.time
    updated_at: datetime.time


class ReadSecrets(BaseModel):
    id: uuid.UUID
    name: Optional[str]=None
    description: str
    secret: str
    key_id: Optional[uuid.UUID]=None
    nonce: Optional[bytes]=None
    created_at: datetime.time
    updated_at: datetime.time
    class Config:
        from_attributes = True




class PostApp1(BaseModel):
    id: str = Field(..., max_length=100)

    class Config:
        from_attributes = True

