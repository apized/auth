package org.apized.auth.integration.mocks

import io.micronaut.context.annotation.Replaces
import io.micronaut.serde.ObjectMapper
import jakarta.inject.Singleton
import org.apized.core.event.ESBAdapter
import org.apized.micronaut.messaging.rabbitmq.RabbitMQESBAdapter
import org.apized.micronaut.test.integration.mocks.AbstractServiceIntegrationMock

import java.time.LocalDateTime

@Singleton
@Replaces(RabbitMQESBAdapter.class)
class ESBAdapterMock extends AbstractServiceIntegrationMock implements ESBAdapter {
  static final List<Map> capturedMessages = new java.util.concurrent.CopyOnWriteArrayList<>()
  @Override
  String getMockedServiceName() {
    'ESB'
  }

  ESBAdapterMock(ObjectMapper mapper) {
    super(mapper)
  }

  @Override
  void send(UUID messageId, LocalDateTime timestamp, String topic, Map<String, Object> headers, Object payload) {
    capturedMessages.add([topic: topic, payload: payload])
    execute(
      'send',
      [
        messageId: messageId,
        timestamp: timestamp,
        topic: topic,
        headers: headers,
        payload: payload
      ],
      Void,
      () -> null
    )
  }
}
