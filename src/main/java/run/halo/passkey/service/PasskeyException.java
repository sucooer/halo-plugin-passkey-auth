package run.halo.passkey.service;

import org.springframework.http.HttpStatus;

/**
 * Business exception carrying an HTTP status and a stable machine readable code.
 */
public class PasskeyException extends RuntimeException {

    private final HttpStatus status;
    private final String code;

    public PasskeyException(HttpStatus status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public PasskeyException(HttpStatus status, String code, String message, Throwable cause) {
        super(message, cause);
        this.status = status;
        this.code = code;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getCode() {
        return code;
    }
}
