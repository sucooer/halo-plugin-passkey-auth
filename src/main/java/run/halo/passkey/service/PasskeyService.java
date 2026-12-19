package run.halo.passkey.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AttestationConveyancePreference;
import com.yubico.webauthn.data.AuthenticatorAssertionResponse;
import com.yubico.webauthn.data.AuthenticatorAttestationResponse;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.AuthenticatorTransport;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.ClientAssertionExtensionOutputs;
import com.yubico.webauthn.data.ClientRegistrationExtensionOutputs;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import java.io.IOException;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import run.halo.app.extension.Metadata;
import run.halo.passkey.config.PasskeyConfigProvider;
import run.halo.passkey.config.RpConfig;
import run.halo.passkey.model.PasskeyCredential;

/**
 * WebAuthn ceremony implementation on top of Yubico's webauthn-server-core.
 *
 * <p>All methods perform blocking cryptography and storage access. Callers must invoke them from a
 * worker thread (for example via {@code Mono.fromCallable(...).subscribeOn(Schedulers.boundedElastic())}).
 */
@Component
@RequiredArgsConstructor
public class PasskeyService {

    public static final int MAX_CREDENTIALS_PER_USER = 10;
    public static final String DEFAULT_LABEL = "通行密钥";
    public static final int MAX_LABEL_LENGTH = 64;

    private final PasskeyCredentialStore store;

    /**
     * Outcome of a successful assertion.
     *
     * @param credential the persisted credential resource, already updated
     * @param result raw Yubico assertion result
     */
    public record AssertionOutcome(PasskeyCredential credential, AssertionResult result) {
        public String username() {
            return credential.getSpec().getUsername();
        }
    }

    /**
     * Generate registration options for the given user.
     */
    public PublicKeyCredentialCreationOptions startRegistration(
            RpConfig config, String username, String displayName) {
        var existing = store.listByUsername(username);
        if (existing.size() >= MAX_CREDENTIALS_PER_USER) {
            throw new PasskeyException(
                    HttpStatus.CONFLICT,
                    "too-many-credentials",
                    "每个账号最多只能绑定 " + MAX_CREDENTIALS_PER_USER + " 个通行密钥，请先删除不再使用的通行密钥。");
        }
        var relyingParty = createRelyingParty(config);
        var user = UserIdentity.builder()
                .name(username)
                .displayName(StringUtils.hasText(displayName) ? displayName : username)
                .id(WebAuthnBytes.fromBase64Url(PasskeyConfigProvider.userHandleForUsername(username)))
                .build();
        var selection = AuthenticatorSelectionCriteria.builder()
                .residentKey(ResidentKeyRequirement.REQUIRED)
                .userVerification(UserVerificationRequirement.REQUIRED)
                .build();
        return relyingParty.startRegistration(StartRegistrationOptions.builder()
                .user(user)
                .authenticatorSelection(selection)
                .build());
    }

    /**
     * Verify the attestation response and persist the new credential.
     */
    public PasskeyCredential finishRegistration(
            RpConfig config,
            PublicKeyCredentialCreationOptions request,
            String username,
            String label,
            String responseJson) {
        var relyingParty = createRelyingParty(config);
        PublicKeyCredential<AuthenticatorAttestationResponse, ClientRegistrationExtensionOutputs> response;
        try {
            response = PublicKeyCredential.parseRegistrationResponseJson(responseJson);
        } catch (IOException | RuntimeException e) {
            throw new PasskeyException(
                    HttpStatus.BAD_REQUEST, "invalid-registration-response", "通行密钥注册响应无效，请重试。", e);
        }
        RegistrationResult result;
        try {
            result = relyingParty.finishRegistration(FinishRegistrationOptions.builder()
                    .request(request)
                    .response(response)
                    .build());
        } catch (RegistrationFailedException | RuntimeException e) {
            throw new PasskeyException(
                    HttpStatus.BAD_REQUEST, "registration-failed", "通行密钥注册验证失败，请重试。", e);
        }

        String credentialId = result.getKeyId().getId().getBase64Url();
        if (!result.isUserVerified()) {
            throw new PasskeyException(
                    HttpStatus.BAD_REQUEST,
                    "user-verification-required",
                    "需要完成设备验证（指纹、面容或设备 PIN）后才能绑定通行密钥。");
        }
        if (store.findByCredentialId(credentialId).isPresent()) {
            throw new PasskeyException(HttpStatus.CONFLICT, "credential-exists", "该通行密钥已经注册过了。");
        }

        List<String> transports = result.getKeyId()
                .getTransports()
                .map(set -> set.stream().map(AuthenticatorTransport::getId).toList())
                .orElseGet(List::of);

        var spec = PasskeyCredential.Spec.builder()
                .username(username)
                .credentialId(credentialId)
                .userHandle(PasskeyConfigProvider.userHandleForUsername(username))
                .publicKeyCose(result.getPublicKeyCose().getBase64Url())
                .signatureCount(result.getSignatureCount())
                .label(sanitizeLabel(label))
                .aaguid(result.getAaguid().getHex())
                .transports(transports)
                .backupEligible(result.isBackupEligible())
                .backedUp(result.isBackedUp())
                .rpId(config.rpId())
                .createdAt(System.currentTimeMillis())
                .build();

        var credential = new PasskeyCredential();
        var metadata = new Metadata();
        metadata.setName(UUID.randomUUID().toString());
        credential.setMetadata(metadata);
        credential.setSpec(spec);
        store.create(credential);
        return credential;
    }

    /**
     * Generate assertion options for a usernameless (discoverable credential) login.
     */
    public AssertionRequest startAssertion(RpConfig config) {
        var relyingParty = createRelyingParty(config);
        return relyingParty.startAssertion(StartAssertionOptions.builder()
                .userVerification(UserVerificationRequirement.REQUIRED)
                .build());
    }

    /**
     * Verify an assertion response and update credential usage metadata.
     */
    public AssertionOutcome finishAssertion(RpConfig config, AssertionRequest request, String responseJson) {
        var relyingParty = createRelyingParty(config);
        PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> response;
        try {
            response = PublicKeyCredential.parseAssertionResponseJson(responseJson);
        } catch (IOException | RuntimeException e) {
            throw new PasskeyException(
                    HttpStatus.UNAUTHORIZED, "invalid-assertion-response", "通行密钥响应无效，请重试。", e);
        }
        AssertionResult result;
        try {
            result = relyingParty.finishAssertion(FinishAssertionOptions.builder()
                    .request(request)
                    .response(response)
                    .build());
        } catch (AssertionFailedException | RuntimeException e) {
            throw new PasskeyException(
                    HttpStatus.UNAUTHORIZED, "assertion-failed", "通行密钥验证失败，请重试或使用其他登录方式。", e);
        }

        if (!result.isUserVerified()) {
            throw new PasskeyException(
                    HttpStatus.UNAUTHORIZED,
                    "user-verification-required",
                    "需要完成设备验证（指纹、面容或设备 PIN）后才能登录。");
        }
        var credential = store.findByCredentialId(result.getCredentialId().getBase64Url())
                .orElseThrow(() -> new PasskeyException(
                        HttpStatus.UNAUTHORIZED, "credential-not-found", "通行密钥未注册或已被删除。"));

        var spec = credential.getSpec();
        spec.setSignatureCount(result.getSignatureCount());
        spec.setLastUsedAt(System.currentTimeMillis());
        spec.setBackedUp(result.isBackedUp());
        spec.setBackupEligible(result.isBackupEligible());
        store.update(credential);
        return new AssertionOutcome(credential, result);
    }

    /**
     * Parse a stored creation options JSON document back into Yubico's model.
     */
    public static PublicKeyCredentialCreationOptions parseCreationOptions(String json) {
        try {
            return PublicKeyCredentialCreationOptions.fromJson(json);
        } catch (JsonProcessingException e) {
            throw new PasskeyException(
                    HttpStatus.BAD_REQUEST, "challenge-invalid", "注册 challenge 无效，请重试。", e);
        }
    }

    /**
     * Parse a stored assertion request JSON document back into Yubico's model.
     */
    public static AssertionRequest parseAssertionRequest(String json) {
        try {
            return AssertionRequest.fromJson(json);
        } catch (JsonProcessingException e) {
            throw new PasskeyException(
                    HttpStatus.BAD_REQUEST, "challenge-invalid", "登录 challenge 无效，请刷新登录页后重试。", e);
        }
    }

    /**
     * Normalize a user supplied passkey label.
     */
    public static String sanitizeLabel(String label) {
        if (!StringUtils.hasText(label)) {
            return DEFAULT_LABEL;
        }
        String cleaned = label.replaceAll("\\p{Cntrl}", " ").replaceAll("\\s+", " ").trim();
        if (cleaned.isEmpty()) {
            return DEFAULT_LABEL;
        }
        if (cleaned.length() > MAX_LABEL_LENGTH) {
            cleaned = cleaned.substring(0, MAX_LABEL_LENGTH).trim();
        }
        return cleaned.isEmpty() ? DEFAULT_LABEL : cleaned;
    }

    private RelyingParty createRelyingParty(RpConfig config) {
        var identity = RelyingPartyIdentity.builder()
                .id(config.rpId())
                .name(config.rpName())
                .build();
        try {
            return RelyingParty.builder()
                    .identity(identity)
                    .credentialRepository(new StoreCredentialRepository(store))
                    .origins(config.origins())
                    .allowOriginSubdomain(true)
                    .attestationConveyancePreference(AttestationConveyancePreference.NONE)
                    .build();
        } catch (IllegalArgumentException e) {
            throw new PasskeyException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "configuration-error",
                    "通行密钥配置无效，请检查 RP ID、允许的来源与站点外部访问地址是否匹配。",
                    e);
        }
    }
}
