package eu.starsong.ghidra;

import eu.starsong.ghidra.reload.BackendManager;
import eu.starsong.ghidra.reload.ProgramState;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.services.ProgramManager;
import ghidra.framework.Application;
import ghidra.framework.main.ApplicationLevelPlugin;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@PluginInfo(
    status = PluginStatus.RELEASED,
    packageName = ghidra.app.DeveloperPluginPackage.NAME,
    category = PluginCategoryNames.ANALYSIS,
    shortDescription = "GhydraMCP Plugin for AI Analysis",
    description = "Persistent loader for the reloadable GhydraMCP HTTP API.",
    servicesRequired = { ProgramManager.class }
)
public class GhydraMCPPlugin extends Plugin implements ApplicationLevelPlugin {
    public static final Map<Integer, GhydraMCPPlugin> activeInstances = new ConcurrentHashMap<>();
    private static BackendManager manager;
    private final int port;
    private final boolean baseInstance;

    public GhydraMCPPlugin(PluginTool tool) {
        super(tool);
        synchronized (GhydraMCPPlugin.class) {
            port = reservePort();
            baseInstance = !activeInstances.values().stream().anyMatch(GhydraMCPPlugin::isBaseInstance);
            activeInstances.put(port, this);
            try {
                if (manager == null) {
                    Path code = Path.of(GhydraMCPPlugin.class.getProtectionDomain().getCodeSource().getLocation().toURI());
                    Path bundled = code.getParent().getParent().resolve("backend/GhydraMCP-backend.jar");
                    Path updates = Application.getUserSettingsDirectory().toPath().resolve("GhydraMCP/updates");
                    manager = new BackendManager(updates, bundled);
                }
                manager.attach(tool, port, baseInstance).whenComplete((bound, failure) -> {
                    if (failure != null) {
                        activeInstances.remove(port, this);
                        Msg.error(this, "GhydraMCP listener failed to start", failure);
                    } else Msg.info(this, "GhydraMCP loader listening on port " + bound);
                });
            } catch (Exception failure) {
                activeInstances.remove(port, this);
                Msg.error(this, "GhydraMCP loader initialization failed", failure);
            }
        }
    }

    private static int reservePort() {
        for (int candidate = 8192; candidate < 8192 + 256; candidate++) {
            if (activeInstances.containsKey(candidate)) continue;
            try (ServerSocket socket = new ServerSocket(candidate)) { return candidate; }
            catch (IOException ignored) { /* Try the next CodeBrowser port. */ }
        }
        throw new IllegalStateException("No GhydraMCP port available");
    }

    @Override public void dispose() {
        activeInstances.remove(port, this);
        if (manager != null) manager.detach(tool);
        super.dispose();
    }

    public Program getCurrentProgram() { return tool == null ? null : ProgramState.current(tool); }
    public int getPort() { return port; }
    public boolean isBaseInstance() { return baseInstance; }
}
