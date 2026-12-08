package com.aegis.gateway.policycontrol;

import com.aegis.gateway.soar.DynamicWafService;
import com.aegis.gateway.workflow.WorkflowStateService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.Message;
import org.springframework.data.redis.connection.MessageListener;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;

/**
 * Subscribes to Redis Pub/Sub channel aegis:policy:sync so kill-switch toggles,
 * WAF bans, and per-rule rollbacks propagate immediately across gateway replicas.
 */
@Component
public class PolicySyncSubscriber implements MessageListener {

    private static final Logger log = LoggerFactory.getLogger(PolicySyncSubscriber.class);

    private final PolicyKillSwitchService policyKillSwitchService;
    private final WorkflowStateService workflowStateService;
    private final DynamicWafService dynamicWafService;

    public PolicySyncSubscriber(
            PolicyKillSwitchService policyKillSwitchService,
            WorkflowStateService workflowStateService,
            DynamicWafService dynamicWafService) {
        this.policyKillSwitchService = policyKillSwitchService;
        this.workflowStateService = workflowStateService;
        this.dynamicWafService = dynamicWafService;
    }

    @Override
    public void onMessage(Message message, byte[] pattern) {
        if (message == null || message.getBody() == null) {
            return;
        }
        String payload = new String(message.getBody(), StandardCharsets.UTF_8).trim();
        log.info("Received cluster policy sync event: {}", payload);

        if (payload.startsWith("ROLLBACK:")) {
            String ruleId = payload.substring("ROLLBACK:".length()).trim();
            workflowStateService.removeRuleById(ruleId);
            dynamicWafService.removeBan(ruleId);
        }
        policyKillSwitchService.hydrateFromPersistentStore();
    }
}
