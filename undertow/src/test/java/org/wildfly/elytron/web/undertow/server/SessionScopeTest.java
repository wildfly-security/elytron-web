/*
 * Copyright 2026 Red Hat, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.wildfly.elytron.web.undertow.server;

import static org.junit.Assert.assertEquals;

import java.io.IOException;

import org.apache.http.client.methods.HttpGet;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClientBuilder;
import org.apache.http.util.EntityUtils;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.wildfly.security.http.HttpScope;
import org.wildfly.security.http.Scope;

import io.undertow.Undertow;
import io.undertow.server.HttpServerExchange;
import io.undertow.server.session.InMemorySessionManager;
import io.undertow.server.session.SessionAttachmentHandler;
import io.undertow.server.session.SessionCookieConfig;
import io.undertow.server.session.SessionManager;

/**
 * Test case for the session scope of a request while a concurrent request invalidates the session.
 */
public class SessionScopeTest {

    private static final int PORT = 7776;
    private static final String KEY = "key";
    private static final String VALUE = "value";

    private final SessionManager sessionManager = new InMemorySessionManager("test");
    private Undertow server;

    @Before
    public void startServer() {
        server = Undertow.builder()
                .addHttpListener(PORT, "localhost")
                .setHandler(new SessionAttachmentHandler(this::handleRequest, sessionManager, new SessionCookieConfig()))
                .build();
        server.start();
    }

    @After
    public void stopServer() {
        server.stop();
    }

    private void handleRequest(HttpServerExchange exchange) {
        HttpScope scope = new ElytronHttpExchange(exchange).getScope(Scope.SESSION);

        if (scope.create()) {
            scope.setAttachment(KEY, VALUE);
        } else if (exchange.getQueryParameters().containsKey("invalidate")) {
            sessionManager.getSession(scope.getID()).invalidate(null);
        }

        exchange.getResponseSender().send(String.valueOf(scope.getAttachment(KEY)));
    }

    @Test
    public void testGetAttachment() throws Exception {
        try (CloseableHttpClient client = HttpClientBuilder.create().build()) {
            assertEquals(VALUE, get(client, ""));
            assertEquals(VALUE, get(client, ""));
        }
    }

    @Test
    public void testGetAttachmentAfterConcurrentInvalidate() throws Exception {
        try (CloseableHttpClient client = HttpClientBuilder.create().build()) {
            assertEquals(VALUE, get(client, ""));
            assertEquals("null", get(client, "?invalidate"));
        }
    }

    private static String get(CloseableHttpClient client, String query) throws IOException {
        return client.execute(new HttpGet("http://localhost:" + PORT + "/" + query), response -> EntityUtils.toString(response.getEntity()));
    }

}
