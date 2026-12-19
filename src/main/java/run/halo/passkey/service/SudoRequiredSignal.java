package run.halo.passkey.service;

import java.util.List;

/**
 * Signals that a sensitive operation requires Halo sudo confirmation. Rendered as a
 * {@code application/problem+json} response compatible with Halo's frontend sudo modal.
 */
public class SudoRequiredSignal extends RuntimeException {

    private final List<String> methods;
    private final String instance;

    public SudoRequiredSignal(List<String> methods, String instance) {
        super("Sudo confirmation required");
        this.methods = methods == null ? List.of() : List.copyOf(methods);
        this.instance = instance;
    }

    public List<String> getMethods() {
        return methods;
    }

    public String getInstance() {
        return instance;
    }
}
