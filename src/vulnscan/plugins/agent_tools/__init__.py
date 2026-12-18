"""autonomous_discovery 阶段的 agent_tool 插件集合。

每个插件声明 Config（yaml 部署配置）与 Args（LLM function-calling 入参）双 model， handler 签名为
(context, config, args)，由 PluginExecutor.run_tool 调用。
"""
