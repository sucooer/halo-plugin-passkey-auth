package run.halo.passkey;

import org.springframework.stereotype.Component;
import run.halo.app.extension.Scheme;
import run.halo.app.extension.SchemeManager;
import run.halo.app.extension.index.IndexSpecs;
import run.halo.app.plugin.BasePlugin;
import run.halo.app.plugin.PluginContext;
import run.halo.passkey.model.PasskeyCredential;

/**
 * Plugin entry point. Registers the custom model and its indexes.
 */
@Component
public class PasskeyAuthPlugin extends BasePlugin {

    private final SchemeManager schemeManager;

    public PasskeyAuthPlugin(PluginContext pluginContext, SchemeManager schemeManager) {
        super(pluginContext);
        this.schemeManager = schemeManager;
    }

    @Override
    public void start() {
        schemeManager.register(PasskeyCredential.class, indexSpecs -> {
            indexSpecs.add(IndexSpecs.<PasskeyCredential, String>single("spec.username", String.class)
                    .indexFunc(credential -> credential.getSpec() == null
                            ? null
                            : credential.getSpec().getUsername()));
            indexSpecs.add(IndexSpecs.<PasskeyCredential, String>single("spec.credentialId", String.class)
                    .indexFunc(credential -> credential.getSpec() == null
                            ? null
                            : credential.getSpec().getCredentialId()));
            indexSpecs.add(IndexSpecs.<PasskeyCredential, String>single("spec.userHandle", String.class)
                    .indexFunc(credential -> credential.getSpec() == null
                            ? null
                            : credential.getSpec().getUserHandle()));
        });
    }

    @Override
    public void stop() {
        schemeManager.unregister(Scheme.buildFromType(PasskeyCredential.class));
    }
}
