package eu.starsong.ghidra.reload;

import ghidra.framework.plugintool.PluginTool;

/** Only Ghidra and loader types may cross the classloader boundary. */
public record BackendContext(PluginTool tool, int port, boolean baseInstance) {}
