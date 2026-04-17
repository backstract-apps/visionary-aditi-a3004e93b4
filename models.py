from sqlalchemy.ext.declarative import as_declarative, declared_attr
from sqlalchemy.orm import class_mapper
import uuid
from datetime import datetime
from decimal import Decimal

from sqlalchemy import Column, Integer, String, Boolean, DateTime, Time, Float, Text, ForeignKey, JSON, Numeric, Date, \
    TIMESTAMP, UUID, LargeBinary, text as text_sql, Interval
from sqlalchemy.types import Enum
from sqlalchemy.ext.declarative import declarative_base


@as_declarative()
class Base:
    id: int
    __name__: str

    # Auto-generate table name if not provided
    @declared_attr
    def __tablename__(cls):
        return cls.__name__.lower()

    # Generic to_dict() method
    def to_dict(self):
        """
        Converts the SQLAlchemy model instance to a dictionary, ensuring UUID fields are converted to strings.
        """
        result = {}
        for column in class_mapper(self.__class__).columns:
            value = getattr(self, column.key)
                # Handle UUID fields
            if isinstance(value, uuid.UUID):
                value = str(value)
            # Handle datetime fields
            elif isinstance(value, datetime):
                value = value.isoformat()  # Convert to ISO 8601 string
            # Handle Decimal fields
            elif isinstance(value, Decimal):
                value = float(value)

            result[column.key] = value
        return result




class AuditLogEntries(Base):
    __tablename__ = "audit_log_entries"

    instance_id = Column(UUID, nullable=True)
    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    payload = Column(JSON, nullable=True)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    ip_address = Column(String)


class CustomOauthProviders(Base):
    __tablename__ = "custom_oauth_providers"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    provider_type = Column(String)
    identifier = Column(String)
    name = Column(String)
    client_id = Column(String)
    client_secret = Column(String)
    acceptable_client_ids = Column(String)
    scopes = Column(String)
    pkce_enabled = Column(Boolean)
    attribute_mapping = Column(JSON)
    authorization_params = Column(JSON)
    enabled = Column(Boolean)
    email_optional = Column(Boolean)
    issuer = Column(String, nullable=True)
    discovery_url = Column(String, nullable=True)
    skip_nonce_check = Column(Boolean)
    cached_discovery = Column(JSON, nullable=True)
    discovery_cached_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    authorization_url = Column(String, nullable=True)
    token_url = Column(String, nullable=True)
    userinfo_url = Column(String, nullable=True)
    jwks_uri = Column(String, nullable=True)
    created_at = Column(Time, server_default=text_sql("now()"))
    updated_at = Column(Time, server_default=text_sql("now()"))


class FlowState(Base):
    __tablename__ = "flow_state"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    user_id = Column(UUID, nullable=True)
    auth_code = Column(String, nullable=True)
    code_challenge_method = Column(String, nullable=True)
    code_challenge = Column(String, nullable=True)
    provider_type = Column(String)
    provider_access_token = Column(String, nullable=True)
    provider_refresh_token = Column(String, nullable=True)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    authentication_method = Column(String)
    auth_code_issued_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    invite_token = Column(String, nullable=True)
    referrer = Column(String, nullable=True)
    oauth_client_state_id = Column(UUID, nullable=True)
    linking_target_id = Column(UUID, nullable=True)
    email_optional = Column(Boolean)


class Identities(Base):
    __tablename__ = "identities"

    provider_id = Column(String)
    user_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    identity_data = Column(JSON)
    provider = Column(String)
    last_sign_in_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    email = Column(String, nullable=True)
    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))


class Instances(Base):
    __tablename__ = "instances"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    uuid = Column(UUID, nullable=True)
    raw_base_config = Column(String, nullable=True)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))


class MfaAmrClaims(Base):
    __tablename__ = "mfa_amr_claims"

    session_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    created_at = Column(Time, server_default=text_sql("now()"))
    updated_at = Column(Time, server_default=text_sql("now()"))
    authentication_method = Column(String)
    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))


class MfaChallenges(Base):
    __tablename__ = "mfa_challenges"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    factor_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    created_at = Column(Time, server_default=text_sql("now()"))
    verified_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    ip_address = Column(String)
    otp_code = Column(String, nullable=True)
    web_authn_session_data = Column(JSON, nullable=True)


class MfaFactors(Base):
    __tablename__ = "mfa_factors"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    user_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    friendly_name = Column(String, nullable=True)
    factor_type = Column(String)
    status = Column(String)
    created_at = Column(Time, server_default=text_sql("now()"))
    updated_at = Column(Time, server_default=text_sql("now()"))
    secret = Column(String, nullable=True)
    phone = Column(String, nullable=True)
    last_challenged_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    web_authn_credential = Column(JSON, nullable=True)
    web_authn_aaguid = Column(UUID, nullable=True)
    last_webauthn_challenge_data = Column(JSON, nullable=True)


class OauthAuthorizations(Base):
    __tablename__ = "oauth_authorizations"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    authorization_id = Column(String)
    client_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    user_id = Column(UUID, nullable=True)
    redirect_uri = Column(String)
    scope = Column(String)
    state = Column(String, nullable=True)
    resource = Column(String, nullable=True)
    code_challenge = Column(String, nullable=True)
    code_challenge_method = Column(String, nullable=True)
    response_type = Column(String)
    status = Column(String)
    authorization_code = Column(String, nullable=True)
    created_at = Column(Time, server_default=text_sql("now()"))
    expires_at = Column(Time, server_default=text_sql("now()"))
    approved_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    nonce = Column(String, nullable=True)


class OauthClientStates(Base):
    __tablename__ = "oauth_client_states"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    provider_type = Column(String)
    code_verifier = Column(String, nullable=True)
    created_at = Column(Time, server_default=text_sql("now()"))


class OauthClients(Base):
    __tablename__ = "oauth_clients"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    client_secret_hash = Column(String, nullable=True)
    registration_type = Column(String)
    redirect_uris = Column(String)
    grant_types = Column(String)
    client_name = Column(String, nullable=True)
    client_uri = Column(String, nullable=True)
    logo_uri = Column(String, nullable=True)
    created_at = Column(Time, server_default=text_sql("now()"))
    updated_at = Column(Time, server_default=text_sql("now()"))
    deleted_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    client_type = Column(String)
    token_endpoint_auth_method = Column(String)


class OauthConsents(Base):
    __tablename__ = "oauth_consents"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    user_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    client_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    scopes = Column(String)
    granted_at = Column(Time, server_default=text_sql("now()"))
    revoked_at = Column(Time, nullable=True, server_default=text_sql("now()"))


class OneTimeTokens(Base):
    __tablename__ = "one_time_tokens"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    user_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    token_type = Column(String)
    token_hash = Column(String)
    relates_to = Column(String)
    created_at = Column(Time, server_default=text_sql("now()"))
    updated_at = Column(Time, server_default=text_sql("now()"))


class RefreshTokens(Base):
    __tablename__ = "refresh_tokens"

    instance_id = Column(UUID, nullable=True)
    id = Column(Integer, primary_key=True, autoincrement=True)
    token = Column(String, nullable=True)
    user_id = Column(String, nullable=True)
    revoked = Column(Boolean, nullable=True)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    parent = Column(String, nullable=True)
    session_id = Column(UUID, nullable=True)


class SamlProviders(Base):
    __tablename__ = "saml_providers"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    sso_provider_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    entity_id = Column(String)
    metadata_xml = Column(String)
    metadata_url = Column(String, nullable=True)
    attribute_mapping = Column(JSON, nullable=True)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    name_id_format = Column(String, nullable=True)


class SamlRelayStates(Base):
    __tablename__ = "saml_relay_states"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    sso_provider_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    request_id = Column(String)
    for_email = Column(String, nullable=True)
    redirect_to = Column(String, nullable=True)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    flow_state_id = Column(UUID, nullable=True)


class SchemaMigrations(Base):
    __tablename__ = "schema_migrations"

    version = Column(String, primary_key=True)


class Sessions(Base):
    __tablename__ = "sessions"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    user_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    factor_id = Column(UUID, nullable=True)
    aal = Column(String, nullable=True)
    not_after = Column(Time, nullable=True, server_default=text_sql("now()"))
    refreshed_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    user_agent = Column(String, nullable=True)
    ip = Column(String, nullable=True)
    tag = Column(String, nullable=True)
    oauth_client_id = Column(UUID, nullable=True)
    refresh_token_hmac_key = Column(String, nullable=True)
    refresh_token_counter = Column(Integer, nullable=True)
    scopes = Column(String, nullable=True)


class SsoDomains(Base):
    __tablename__ = "sso_domains"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    sso_provider_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    domain = Column(String)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))


class SsoProviders(Base):
    __tablename__ = "sso_providers"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    resource_id = Column(String, nullable=True)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    disabled = Column(Boolean, nullable=True)


class Users(Base):
    __tablename__ = "users"

    instance_id = Column(UUID, nullable=True)
    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    aud = Column(String, nullable=True)
    role = Column(String, nullable=True)
    email = Column(String, nullable=True)
    encrypted_password = Column(String, nullable=True)
    email_confirmed_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    invited_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    confirmation_token = Column(String, nullable=True)
    confirmation_sent_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    recovery_token = Column(String, nullable=True)
    recovery_sent_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    email_change_token_new = Column(String, nullable=True)
    email_change = Column(String, nullable=True)
    email_change_sent_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    last_sign_in_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    raw_app_meta_data = Column(JSON, nullable=True)
    raw_user_meta_data = Column(JSON, nullable=True)
    is_super_admin = Column(Boolean, nullable=True)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    phone = Column(String, nullable=True)
    phone_confirmed_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    phone_change = Column(String, nullable=True)
    phone_change_token = Column(String, nullable=True)
    phone_change_sent_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    confirmed_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    email_change_token_current = Column(String, nullable=True)
    email_change_confirm_status = Column(Integer, nullable=True)
    banned_until = Column(Time, nullable=True, server_default=text_sql("now()"))
    reauthentication_token = Column(String, nullable=True)
    reauthentication_sent_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    is_sso_user = Column(Boolean)
    deleted_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    is_anonymous = Column(Boolean)


class WebauthnChallenges(Base):
    __tablename__ = "webauthn_challenges"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    user_id = Column(UUID, nullable=True)
    challenge_type = Column(String)
    session_data = Column(JSON)
    created_at = Column(Time, server_default=text_sql("now()"))
    expires_at = Column(Time, server_default=text_sql("now()"))


class WebauthnCredentials(Base):
    __tablename__ = "webauthn_credentials"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    user_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    credential_id = Column(LargeBinary)
    public_key = Column(LargeBinary)
    attestation_type = Column(String)
    aaguid = Column(UUID, nullable=True)
    sign_count = Column(Integer)
    transports = Column(JSON)
    backup_eligible = Column(Boolean)
    backed_up = Column(Boolean)
    friendly_name = Column(String)
    created_at = Column(Time, server_default=text_sql("now()"))
    updated_at = Column(Time, server_default=text_sql("now()"))
    last_used_at = Column(Time, nullable=True, server_default=text_sql("now()"))


class Data(Base):
    __tablename__ = "data"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(Time, server_default=text_sql("now()"))
    house_name = Column(String, nullable=True)
    apartment_number = Column(Integer, nullable=True)


class People(Base):
    __tablename__ = "people"

    id = Column(Integer, primary_key=True, autoincrement=True)
    first_name = Column(String, nullable=True)
    last_name = Column(String, nullable=True)
    email = Column(String, nullable=True)
    phone = Column(String, nullable=True)


class TestUser(Base):
    __tablename__ = "test_user"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(Time, server_default=text_sql("now()"))
    user_name = Column(Integer, nullable=True)


class UserDetail(Base):
    __tablename__ = "user_detail"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(Time, server_default=text_sql("now()"))


class Messages(Base):
    __tablename__ = "messages"

    topic = Column(String)
    extension = Column(String)
    payload = Column(JSON, nullable=True)
    event = Column(String, nullable=True)
    private = Column(Boolean, nullable=True)
    updated_at = Column(Time, server_default=text_sql("now()"))
    inserted_at = Column(Time, primary_key=True, server_default=text_sql("now()"))
    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))


class SchemaMigrations(Base):
    __tablename__ = "schema_migrations"

    version = Column(Integer, primary_key=True)
    inserted_at = Column(Time, nullable=True, server_default=text_sql("now()"))


class Subscription(Base):
    __tablename__ = "subscription"

    id = Column(Integer, primary_key=True, autoincrement=True)
    subscription_id = Column(UUID, server_default=text_sql("gen_random_uuid()"))
    entity = Column(String)
    filters = Column(String)
    claims = Column(JSON)
    claims_role = Column(String)
    created_at = Column(Time, server_default=text_sql("now()"))
    action_filter = Column(String, nullable=True)


class Buckets(Base):
    __tablename__ = "buckets"

    id = Column(String, primary_key=True)
    name = Column(String)
    owner = Column(UUID, nullable=True)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    public = Column(Boolean, nullable=True)
    avif_autodetection = Column(Boolean, nullable=True)
    file_size_limit = Column(Integer, nullable=True)
    allowed_mime_types = Column(String, nullable=True)
    owner_id = Column(String, nullable=True)
    type = Column(String)


class BucketsAnalytics(Base):
    __tablename__ = "buckets_analytics"

    name = Column(String)
    type = Column(String)
    format = Column(String)
    created_at = Column(Time, server_default=text_sql("now()"))
    updated_at = Column(Time, server_default=text_sql("now()"))
    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    deleted_at = Column(Time, nullable=True, server_default=text_sql("now()"))


class BucketsVectors(Base):
    __tablename__ = "buckets_vectors"

    id = Column(String, primary_key=True)
    type = Column(String)
    created_at = Column(Time, server_default=text_sql("now()"))
    updated_at = Column(Time, server_default=text_sql("now()"))


class Migrations(Base):
    __tablename__ = "migrations"

    id = Column(Integer, primary_key=True)
    name = Column(String)
    hash = Column(String)
    executed_at = Column(Time, nullable=True, server_default=text_sql("now()"))


class Objects(Base):
    __tablename__ = "objects"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    bucket_id = Column(String, nullable=True)
    name = Column(String, nullable=True)
    owner = Column(UUID, nullable=True)
    created_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    updated_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    last_accessed_at = Column(Time, nullable=True, server_default=text_sql("now()"))
    metadata = Column(JSON, nullable=True)
    path_tokens = Column(String, nullable=True)
    version = Column(String, nullable=True)
    owner_id = Column(String, nullable=True)
    user_metadata = Column(JSON, nullable=True)


class S3MultipartUploads(Base):
    __tablename__ = "s3_multipart_uploads"

    id = Column(String, primary_key=True)
    in_progress_size = Column(Integer)
    upload_signature = Column(String)
    bucket_id = Column(String)
    key = Column(String)
    version = Column(String)
    owner_id = Column(String, nullable=True)
    created_at = Column(Time, server_default=text_sql("now()"))
    user_metadata = Column(JSON, nullable=True)
    metadata = Column(JSON, nullable=True)


class S3MultipartUploadsParts(Base):
    __tablename__ = "s3_multipart_uploads_parts"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    upload_id = Column(String)
    size = Column(Integer)
    part_number = Column(Integer)
    bucket_id = Column(String)
    key = Column(String)
    etag = Column(String)
    owner_id = Column(String, nullable=True)
    version = Column(String)
    created_at = Column(Time, server_default=text_sql("now()"))


class VectorIndexes(Base):
    __tablename__ = "vector_indexes"

    id = Column(String, primary_key=True)
    name = Column(String)
    bucket_id = Column(String)
    data_type = Column(String)
    dimension = Column(Integer)
    distance_metric = Column(String)
    metadata_configuration = Column(JSON, nullable=True)
    created_at = Column(Time, server_default=text_sql("now()"))
    updated_at = Column(Time, server_default=text_sql("now()"))


class Secrets(Base):
    __tablename__ = "secrets"

    id = Column(UUID, primary_key=True, server_default=text_sql("gen_random_uuid()"))
    name = Column(String, nullable=True)
    description = Column(String)
    secret = Column(String)
    key_id = Column(UUID, nullable=True)
    nonce = Column(LargeBinary, nullable=True)
    created_at = Column(Time, server_default=text_sql("now()"))
    updated_at = Column(Time, server_default=text_sql("now()"))


