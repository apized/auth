package org.apized.auth.integration.mocks


import io.micronaut.context.annotation.Replaces
import io.micronaut.context.annotation.Requires
import io.micronaut.serde.ObjectMapper
import jakarta.inject.Singleton
import org.apized.auth.api.oauth.Oauth
import org.apized.auth.api.user.User
import org.apized.auth.oauth.AuthOauthClient
import org.apized.auth.oauth.OauthClient
import org.apized.micronaut.test.integration.mocks.AbstractServiceIntegrationMock

@Singleton
@Requires(notEnv = 'real-session-test')
@Replaces(AuthOauthClient.class)
class OauthClientMock extends AbstractServiceIntegrationMock implements OauthClient {
  OauthClientMock(ObjectMapper mapper) {
    super(mapper)
  }

  @Override
  User getUser(Oauth oauth, String code, Map<String, Object> props, String redirect) {
    addExecution('getUser', [ oauth: oauth, code: code, props: props, redirect: redirect ])
    if (getExpectation('getUser')) {
      mapper.readValue(getExpectation('getUser'), User)
    } else {
      null
    }
  }

  @Override
  String getMockedServiceName() {
    return "OauthClient"
  }
}
