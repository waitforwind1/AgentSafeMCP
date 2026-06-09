package com.hoops.agentsafemcp.tools;


import org.springframework.ai.tool.ToolCallbackProvider;
import org.springframework.ai.tool.method.MethodToolCallbackProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class ToolRegistryConfig {

    @Bean
    public ToolCallbackProvider agentSafeToolCallbackProvider(AgentSafeTools agentSafeTools) {
        return MethodToolCallbackProvider.builder()
                .toolObjects(agentSafeTools)
                .build();
    }
}