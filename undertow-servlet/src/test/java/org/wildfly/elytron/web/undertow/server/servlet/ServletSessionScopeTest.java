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

package org.wildfly.elytron.web.undertow.server.servlet;

import static org.junit.Assert.assertEquals;

import java.io.IOException;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.apache.http.client.methods.HttpGet;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClientBuilder;
import org.apache.http.util.EntityUtils;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.wildfly.elytron.web.undertow.server.ScopeSessionListener;
import org.wildfly.security.http.HttpScope;
import org.wildfly.security.http.Scope;

import io.undertow.Undertow;
import io.undertow.server.HttpServerExchange;
import io.undertow.server.session.Session;
import io.undertow.server.session.SessionCookieConfig;
import io.undertow.servlet.Servlets;
import io.undertow.servlet.api.DeploymentInfo;
import io.undertow.servlet.api.DeploymentManager;
import io.undertow.servlet.handlers.ServletRequestContext;

/**
 * Test case for the session scope of a servlet request while a concurrent request invalidates the session or changes its ID.
 */
public class ServletSessionScopeTest {

    private static final int PORT = 7776;
    private static final String KEY = "key";
    private static final String VALUE = "value";
    private static final String ILLEGAL_STATE = "IllegalStateException";

    private DeploymentManager deployment;
    private Undertow server;

    @Before
    public void startServer() throws Exception {
        DeploymentInfo deploymentInfo = Servlets.deployment()
                .setClassLoader(ServletSessionScopeTest.class.getClassLoader())
                .setContextPath("/")
                .setDeploymentName("test.war")
                .addServlets(Servlets.servlet(ScopeServlet.class).addMapping("/"));
        deployment = Servlets.newContainer().addDeployment(deploymentInfo);
        deployment.deploy();
        server = Undertow.builder()
                .addHttpListener(PORT, "localhost")
                .setHandler(deployment.start())
                .build();
        server.start();
    }

    @After
    public void stopServer() throws Exception {
        server.stop();
        deployment.stop();
        deployment.undeploy();
    }

    @Test
    public void testGetAttachment() throws Exception {
        assertSecondResponse(VALUE, "getAttachment");
    }

    @Test
    public void testGetAttachmentAfterConcurrentInvalidate() throws Exception {
        assertSecondResponse("null", "invalidate&getAttachment");
    }

    @Test
    public void testChangeID() throws Exception {
        assertSecondResponse("true", "changeID");
    }

    @Test
    public void testChangeIDAfterConcurrentInvalidate() throws Exception {
        assertSecondResponse(ILLEGAL_STATE, "invalidate&changeID");
    }

    @Test
    public void testChangeIDAfterConcurrentChangeID() throws Exception {
        assertSecondResponse(ILLEGAL_STATE, "concurrentChangeID&changeID");
    }

    private static void assertSecondResponse(String expected, String query) throws IOException {
        try (CloseableHttpClient client = HttpClientBuilder.create().build()) {
            assertEquals(VALUE, get(client, "getAttachment"));
            assertEquals(expected, get(client, query));
        }
    }

    private static String get(CloseableHttpClient client, String query) throws IOException {
        return client.execute(new HttpGet("http://localhost:" + PORT + "/?" + query), response -> EntityUtils.toString(response.getEntity()));
    }

    /**
     * Gets the session scope, lets the session change as a concurrent request does, and writes the result of the requested method of the scope.
     */
    public static class ScopeServlet extends HttpServlet {

        @Override
        protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
            ServletRequestContext context = ServletRequestContext.requireCurrent();
            HttpServerExchange exchange = context.getExchange();
            HttpScope scope = new ElytronHttpServletExchange(exchange, ScopeSessionListener.builder().build()).getScope(Scope.SESSION);

            if (scope.create()) {
                scope.setAttachment(KEY, VALUE);
            }

            String id = scope.getID();
            Session session = context.getDeployment().getSessionManager().getSession(id);

            if (request.getParameter("invalidate") != null) {
                session.invalidate(null);
            } else if (request.getParameter("concurrentChangeID") != null) {
                session.changeSessionId(exchange, new SessionCookieConfig());
            }

            try {
                response.getWriter().print(request.getParameter("changeID") != null ? scope.changeID() && !id.equals(scope.getID()) : scope.getAttachment(KEY));
            } catch (IllegalStateException e) {
                response.getWriter().print(ILLEGAL_STATE);
            }
        }

    }

}
