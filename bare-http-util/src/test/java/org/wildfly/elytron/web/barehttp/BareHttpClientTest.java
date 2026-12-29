/*
 * JBoss, Home of Professional Open Source
 *
 * Copyright 2026 Red Hat, Inc. and/or its affiliates.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.wildfly.elytron.web.barehttp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.Test;

/**
 * Tests for the response handling of the {@link BareHttpClient}, in particular the reading of
 * responses of arbitrary size delivered in arbitrarily fragmented segments for both fixed length
 * and chunked responses.
 *
 * @author <a href="mailto:darran.lofthouse@jboss.com">Darran Lofthouse</a>
 */
public class BareHttpClientTest {

    /**
     * Timeout for a single test, in milliseconds.
     */
    private static final int TEST_TIMEOUT_MILLIS = 10_000;

    /*
     * Fixed length message bodies.
     */

    /**
     * A small response that fits within a single segment - the baseline case that is expected to
     * pass against the previous implementation as well.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testFixedLengthSingleSegment() throws Exception {
        try (ScriptedServer server = ScriptedServer.start(
                List.of(new Response(fixedLengthResponse("hello"), false)), Integer.MAX_VALUE)) {
            BareHttpResponse response = execute(BareHttpClient.builder().build().target("localhost", server.getPort()));

            assertEquals(200, response.getStatusCode());
            assertEquals(5, response.getContentLength());
            assertEquals("hello", response.getMessageBody());
        }
    }

    /**
     * A response substantially larger than the read buffer, delivered in multiple segments.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testFixedLengthLargerThanBuffer() throws Exception {
        String body = repeat("0123456789abcdef", 2048); // 32768 bytes.

        try (ScriptedServer server = ScriptedServer.start(
                List.of(new Response(fixedLengthResponse(body), false)), 4096)) {
            BareHttpResponse response = execute(BareHttpClient.builder().build().target("localhost", server.getPort()));

            assertEquals(200, response.getStatusCode());
            assertEquals(body.length(), response.getContentLength());
            assertEquals(body, response.getMessageBody());
        }
    }

    /**
     * A response delivered one byte at a time - every line of the header block and the body itself
     * is fragmented across reads.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testFixedLengthDeliveredByteByByte() throws Exception {
        String body = repeat("zyxwvutsrq", 100); // 1000 bytes.

        try (ScriptedServer server = ScriptedServer.start(
                List.of(new Response(fixedLengthResponse(body), false)), 1)) {
            BareHttpResponse response = execute(BareHttpClient.builder().build().target("localhost", server.getPort()));

            assertEquals(200, response.getStatusCode());
            assertEquals(body, response.getMessageBody());
        }
    }

    /**
     * Message body framing lengths are derived from the encoded bytes, so a body outside of ASCII
     * round trips through the UTF-8 decode.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testNonAsciiMessageBody() throws Exception {
        String body = "Grüße aus Wien";

        try (ScriptedServer server = ScriptedServer.start(
                List.of(new Response(fixedLengthResponse(body), false)), Integer.MAX_VALUE)) {
            BareHttpResponse response = execute(BareHttpClient.builder().build().target("localhost", server.getPort()));

            assertEquals(body, response.getMessageBody());
        }
    }

    /**
     * A response delivered one byte at a time so each header line and the header block terminator
     * itself is fragmented across reads.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testHeaderBlockDeliveredByteByByte() throws Exception {
        BareHttpClient client = BareHttpClient.builder().build();

        byte[] response = fixedLengthResponse("fragmented", "Set-Cookie: a=b", "Content-Type: text/plain");
        try (ScriptedServer server = ScriptedServer.start(List.of(new Response(response, false)), 1)) {
            BareHttpClient.Target target = client.target("localhost", server.getPort());
            BareHttpResponse result = execute(target);

            assertEquals(200, result.getStatusCode());
            assertEquals("fragmented", result.getMessageBody());
            assertEquals(List.of("text/plain"), result.getHeaders().get("Content-Type"));
            assertTrue(target.hasCookie("a"));
        }
    }

    /*
     * Chunked message bodies.
     */

    /**
     * A small chunked response within a single segment - the baseline case that is expected to pass
     * against the previous implementation as well.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testChunkedSingleSegment() throws Exception {
        try (ScriptedServer server = ScriptedServer.start(
                List.of(new Response(chunkedResponse("hello"), false)), Integer.MAX_VALUE)) {
            BareHttpResponse response = execute(BareHttpClient.builder().build().target("localhost", server.getPort()));

            assertEquals(200, response.getStatusCode());
            assertTrue(response.isChunkedEncoding());
            assertEquals("hello", response.getMessageBody());
        }
    }

    /**
     * A single chunk larger than the accumulation buffer, delivered in multiple segments and
     * forcing the accumulation to grow.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testChunkedLargeChunk() throws Exception {
        String chunk = repeat("AaBbCcDd", 2048); // 16384 bytes - twice the initial buffer size.

        try (ScriptedServer server = ScriptedServer.start(
                List.of(new Response(chunkedResponse(chunk), false)), 1024)) {
            BareHttpResponse response = execute(BareHttpClient.builder().build().target("localhost", server.getPort()));

            assertEquals(chunk, response.getMessageBody());
        }
    }

    /**
     * Multiple chunks delivered one byte at a time so the chunk size lines, the chunk data and the
     * terminating chunk are all fragmented across reads.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testChunkedMultipleChunksByteByByte() throws Exception {
        String chunkOne = "aaaa";
        String chunkTwo = "bbbbbbbb";
        String chunkThree = "cccccccccccccccccccccccccccccc"; // 30 bytes.

        try (ScriptedServer server = ScriptedServer.start(
                List.of(new Response(chunkedResponse(chunkOne, chunkTwo, chunkThree), false)), 1)) {
            BareHttpResponse response = execute(BareHttpClient.builder().build().target("localhost", server.getPort()));

            assertEquals(chunkOne + chunkTwo + chunkThree, response.getMessageBody());
        }
    }

    /**
     * A chunk size line carrying a chunk extension - the size is the hex value ahead of the ';'.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testChunkSizeWithExtension() throws Exception {
        byte[] response = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "5;name=value\r\nhello\r\n0\r\n\r\n").getBytes(StandardCharsets.UTF_8);

        try (ScriptedServer server = ScriptedServer.start(List.of(new Response(response, false)), Integer.MAX_VALUE)) {
            BareHttpResponse result = execute(BareHttpClient.builder().build().target("localhost", server.getPort()));

            assertEquals("hello", result.getMessageBody());
        }
    }

    /*
     * Message body framing edge cases.
     */

    /**
     * A response with neither Content-Length or Transfer-Encoding - the connection closing delimits
     * the message body.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testUnframedBodyDelimitedByConnectionClose() throws Exception {
        byte[] response = "HTTP/1.1 200 OK\r\n\r\nunframed-body".getBytes(StandardCharsets.UTF_8);

        BareHttpClient client = BareHttpClient.builder().build();
        try (ScriptedServer server = ScriptedServer.start(List.of(new Response(response, true)), Integer.MAX_VALUE)) {
            BareHttpClient.Target target = client.target("localhost", server.getPort());
            BareHttpResponse result = execute(target);

            assertEquals(200, result.getStatusCode());
            assertEquals("unframed-body", result.getMessageBody());
            assertFalse("EOF delimits the body - the connection can not be reused.", target.isConnected());
        }
    }

    /**
     * A 204 response can not carry a message body, the response is complete once the header block
     * has arrived.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testStatus204HasNoMessageBody() throws Exception {
        byte[] response = "HTTP/1.1 204 No Content\r\n\r\n".getBytes(StandardCharsets.UTF_8);

        try (ScriptedServer server = ScriptedServer.start(List.of(new Response(response, false)), Integer.MAX_VALUE)) {
            BareHttpResponse result = execute(BareHttpClient.builder().build().target("localhost", server.getPort()));

            assertEquals(204, result.getStatusCode());
            assertEquals("", result.getMessageBody());
        }
    }

    /**
     * A 304 response can not carry a message body, any Content-Length header must be ignored.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testStatus304IgnoresContentLength() throws Exception {
        byte[] response = "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n".getBytes(StandardCharsets.UTF_8);

        try (ScriptedServer server = ScriptedServer.start(List.of(new Response(response, false)), Integer.MAX_VALUE)) {
            BareHttpResponse result = execute(BareHttpClient.builder().build().target("localhost", server.getPort()));

            assertEquals(304, result.getStatusCode());
            assertEquals("", result.getMessageBody());
        }
    }

    /**
     * A response truncated by the connection closing must fail loudly rather than silently return a
     * partial response.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testTruncatedResponse() throws Exception {
        byte[] complete = fixedLengthResponse(repeat("0123456789", 100)); // 1000 bytes.
        byte[] truncated = Arrays.copyOf(complete, complete.length / 2);

        try (ScriptedServer server = ScriptedServer.start(List.of(new Response(truncated, true)), Integer.MAX_VALUE)) {
            try {
                execute(BareHttpClient.builder().build().target("localhost", server.getPort()));
                fail("Expected an IOException due to the truncated response.");
            } catch (IOException expected) {
                assertTrue("Unexpected message: " + expected.getMessage(), expected.getMessage().contains("Truncated response"));
            }
        }
    }

    /**
     * A Content-Length larger than can ever be satisfied must still fail as a truncated response
     * rather than overflow the end offset arithmetic.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testTruncatedResponseWithHugeContentLength() throws Exception {
        byte[] response = "HTTP/1.1 200 OK\r\nContent-Length: 2147483647\r\n\r\n".getBytes(StandardCharsets.UTF_8);

        BareHttpClient client = BareHttpClient.builder().build();
        try (ScriptedServer server = ScriptedServer.start(List.of(new Response(response, true)), Integer.MAX_VALUE)) {
            BareHttpClient.Target target = client.target("localhost", server.getPort());
            try {
                execute(target);
                fail("Expected an IOException due to the truncated response.");
            } catch (IOException expected) {
                assertTrue("Unexpected message: " + expected.getMessage(), expected.getMessage().contains("Truncated response"));
            } finally {
                target.close();
            }
        }
    }

    /**
     * An explicit negative Content-Length is invalid and must fail loudly rather than be treated as
     * a response without framing headers.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testInvalidContentLength() throws Exception {
        byte[] response = "HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\n".getBytes(StandardCharsets.UTF_8);

        BareHttpClient client = BareHttpClient.builder().build();
        try (ScriptedServer server = ScriptedServer.start(List.of(new Response(response, true)), Integer.MAX_VALUE)) {
            BareHttpClient.Target target = client.target("localhost", server.getPort());
            try {
                execute(target);
                fail("Expected an IOException due to the invalid Content-Length.");
            } catch (IOException expected) {
                assertTrue("Unexpected message: " + expected.getMessage(), expected.getMessage().contains("Invalid Content-Length"));
            } finally {
                target.close();
            }
        }
    }

    /**
     * A chunk size must be a valid hex value - a leading '-' must not be accepted.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testInvalidChunkSize() throws Exception {
        byte[] response = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "-5\r\nhello\r\n0\r\n\r\n").getBytes(StandardCharsets.UTF_8);

        BareHttpClient client = BareHttpClient.builder().build();
        try (ScriptedServer server = ScriptedServer.start(List.of(new Response(response, false)), Integer.MAX_VALUE)) {
            BareHttpClient.Target target = client.target("localhost", server.getPort());
            try {
                execute(target);
                fail("Expected a NumberFormatException due to the invalid chunk size.");
            } catch (NumberFormatException expected) {
            } finally {
                target.close();
            }
        }
    }

    /**
     * A connection closed without any response continues to return {@code null}.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testConnectionClosedWithoutResponse() throws Exception {
        BareHttpClient client = BareHttpClient.builder().build();
        try (ScriptedServer server = ScriptedServer.start(
                List.of(new Response(new byte[0], true)), Integer.MAX_VALUE)) {
            BareHttpClient.Target target = client.target("localhost", server.getPort());

            assertNull(execute(target));
            assertFalse("The connection was closed - it can not be reused.", target.isConnected());
        }
    }

    /*
     * Connection reuse.
     */

    /**
     * The server writes both responses before the client sends its second request - the bytes of
     * the second response arrive with the first and must be retained for the reused connection.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testKeepAliveReuseWithPipelinedResponse() throws Exception {
        byte[] both = concat(fixedLengthResponse("first", "Connection: keep-alive"),
                fixedLengthResponse("second", "Connection: keep-alive"));

        BareHttpClient client = BareHttpClient.builder().build();
        ScriptedServer server = ScriptedServer.start(List.of(new Response(both, false)), Integer.MAX_VALUE);
        try {
            BareHttpClient.Target target = client.target("localhost", server.getPort());
            try {
                BareHttpResponse responseOne = execute(target);
                assertEquals("first", responseOne.getMessageBody());
                assertTrue(target.isConnected());

                BareHttpResponse responseTwo = execute(target);
                assertEquals("second", responseTwo.getMessageBody());
            } finally {
                target.close();
            }
        } finally {
            server.close();
        }

        assertNull(server.getFailure());
    }

    /**
     * As {@link #testKeepAliveReuseWithPipelinedResponse()} but the server only writes a prefix of
     * the second response with the first - the remainder is not written until the second request
     * arrives, so the client is deterministically forced to combine the retained prefix bytes with
     * a further read from the connection.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testKeepAliveReuseWithPartialPipelinedResponse() throws Exception {
        byte[] completeSecond = fixedLengthResponse("second", "Connection: keep-alive");
        int split = completeSecond.length / 2; // Splits the second response mid-header block.

        BareHttpClient client = BareHttpClient.builder().build();
        ScriptedServer server = ScriptedServer.start(List.of(
                new Response(concat(fixedLengthResponse("first", "Connection: keep-alive"),
                        Arrays.copyOf(completeSecond, split)), false),
                new Response(Arrays.copyOfRange(completeSecond, split, completeSecond.length), false)),
                Integer.MAX_VALUE);
        try {
            BareHttpClient.Target target = client.target("localhost", server.getPort());
            try {
                BareHttpResponse responseOne = execute(target);
                assertEquals("first", responseOne.getMessageBody());

                BareHttpResponse responseTwo = execute(target);
                assertEquals("second", responseTwo.getMessageBody());
            } finally {
                target.close();
            }
        } finally {
            server.close();
        }

        assertNull(server.getFailure());
    }

    /**
     * The trailer section following the final zero length chunk is skipped (delivered byte at a
     * time so it is fragmented) and must not corrupt the framing of the following response on the
     * reused connection.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testTrailerSectionSkipped() throws Exception {
        byte[] first = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                + "5\r\nhello\r\n0\r\nX-Trailer: value\r\n\r\n").getBytes(StandardCharsets.UTF_8);

        BareHttpClient client = BareHttpClient.builder().build();
        ScriptedServer server = ScriptedServer.start(List.of(
                new Response(first, false),
                new Response(fixedLengthResponse("second"), false)), 1);
        try {
            BareHttpClient.Target target = client.target("localhost", server.getPort());
            try {
                BareHttpResponse responseOne = execute(target);
                assertEquals("hello", responseOne.getMessageBody());

                BareHttpResponse responseTwo = execute(target);
                assertEquals("second", responseTwo.getMessageBody());
            } finally {
                target.close();
            }
        } finally {
            server.close();
        }

        assertNull(server.getFailure());
    }

    /**
     * A close delimited response that declares {@code Connection: keep-alive} still can not be
     * reused once the peer closes the connection to delimit the message body - the next request
     * must transparently open a new connection.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testReconnectAfterCloseDelimitedResponse() throws Exception {
        byte[] first = "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\nfirst-body".getBytes(StandardCharsets.UTF_8);

        BareHttpClient client = BareHttpClient.builder().build();
        ScriptedServer server = ScriptedServer.start(List.of(
                new Response(first, true),
                new Response(fixedLengthResponse("second", "Connection: keep-alive"), false)), Integer.MAX_VALUE);
        try {
            BareHttpClient.Target target = client.target("localhost", server.getPort());
            try {
                BareHttpResponse responseOne = execute(target);
                assertEquals("first-body", responseOne.getMessageBody());
                assertFalse("The peer closed the connection to delimit the body.", target.isConnected());

                BareHttpResponse responseTwo = execute(target);
                assertEquals("second", responseTwo.getMessageBody());
                assertTrue("A new connection was opened for the second request.", target.isConnected());
            } finally {
                target.close();
            }
        } finally {
            server.close();
        }

        assertNull(server.getFailure());
    }

    /**
     * A cookie set by the first response must be sent with the second request on the reused
     * connection.
     */
    @Test(timeout = TEST_TIMEOUT_MILLIS)
    public void testSetCookieSentWithSubsequentRequest() throws Exception {
        BareHttpClient client = BareHttpClient.builder().build();
        ScriptedServer server = ScriptedServer.start(List.of(
                new Response(fixedLengthResponse("ok", "Set-Cookie: testCookie=testValue; Path=/",
                        "Connection: keep-alive"), false),
                new Response(fixedLengthResponse("second"), false)), Integer.MAX_VALUE);
        try {
            BareHttpClient.Target target = client.target("localhost", server.getPort());
            try {
                BareHttpResponse first = execute(target);
                assertEquals("ok", first.getMessageBody());
                assertTrue(target.hasCookie("testCookie"));

                BareHttpResponse second = execute(target);
                assertEquals("second", second.getMessageBody());

                List<byte[]> requests = server.getReceivedRequests();
                assertEquals(2, requests.size());
                assertTrue(new String(requests.get(1), StandardCharsets.UTF_8).contains("Cookie: testCookie=testValue"));
            } finally {
                target.close();
            }
        } finally {
            server.close();
        }

        assertNull(server.getFailure());
    }

    /*
     * Test utilities.
     */

    private static BareHttpResponse execute(final BareHttpClient.Target target) throws IOException {
        return target.buildRequest("/test").build().execute();
    }

    private static byte[] fixedLengthResponse(final String body, final String... extraHeaders) {
        byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
        StringBuilder headers = new StringBuilder("HTTP/1.1 200 OK\r\n");
        for (String header : extraHeaders) {
            headers.append(header).append("\r\n");
        }
        // The framing length is derived from the encoded bytes so the helper is safe for
        // non-ASCII message bodies as well.
        headers.append("Content-Length: ").append(bodyBytes.length).append("\r\n\r\n");

        return concat(headers.toString().getBytes(StandardCharsets.UTF_8), bodyBytes);
    }

    private static byte[] chunkedResponse(final String... chunks) {
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        write(response, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        for (String chunk : chunks) {
            byte[] chunkBytes = chunk.getBytes(StandardCharsets.UTF_8);
            write(response, Integer.toHexString(chunkBytes.length) + "\r\n");
            response.write(chunkBytes, 0, chunkBytes.length);
            write(response, "\r\n");
        }
        write(response, "0\r\n\r\n");

        return response.toByteArray();
    }

    private static void write(final ByteArrayOutputStream out, final String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        out.write(bytes, 0, bytes.length);
    }

    private static String repeat(final String unit, final int times) {
        StringBuilder repeated = new StringBuilder(unit.length() * times);
        for (int i = 0; i < times; i++) {
            repeated.append(unit);
        }

        return repeated.toString();
    }

    private static byte[] concat(final byte[]... arrays) {
        int length = 0;
        for (byte[] array : arrays) {
            length += array.length;
        }

        byte[] combined = new byte[length];
        int position = 0;
        for (byte[] array : arrays) {
            System.arraycopy(array, 0, combined, position, array.length);
            position += array.length;
        }

        return combined;
    }

    /**
     * A response to be written by the {@link ScriptedServer}.
     */
    private static class Response {

        private final byte[] bytes;
        private final boolean closeAfter;

        private Response(final byte[] bytes, final boolean closeAfter) {
            this.bytes = bytes;
            this.closeAfter = closeAfter;
        }
    }

    /**
     * A minimal scripted HTTP server for the tests: it accepts connections one at a time and, on
     * each, reads a request and writes the next scripted response, splitting the writes into
     * fragments of the configured size so delivery is forced across multiple reads.
     */
    private static class ScriptedServer implements Closeable {

        /**
         * How long {@link #close()} waits for the server thread to exit, in milliseconds.
         */
        private static final long CLOSE_JOIN_TIMEOUT_MILLIS = 5000;

        private final ServerSocketChannel serverChannel;
        private final List<Response> script;
        private final int fragmentSize;
        private final List<byte[]> receivedRequests = new CopyOnWriteArrayList<>();
        private final Object closeLock = new Object();
        private final Thread serverThread;
        private int served = 0;
        private SocketChannel connection;
        private volatile Exception failure;

        private ScriptedServer(final List<Response> script, final int fragmentSize) throws IOException {
            this.script = new ArrayList<>(script);
            this.fragmentSize = fragmentSize;
            this.serverChannel = ServerSocketChannel.open();
            serverChannel.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));

            this.serverThread = new Thread(this::run, "ScriptedServer");
            serverThread.setDaemon(true);
            serverThread.start();
        }

        static ScriptedServer start(final List<Response> script, final int fragmentSize) throws IOException {
            return new ScriptedServer(script, fragmentSize);
        }

        int getPort() {
            try {
                return ((InetSocketAddress) serverChannel.getLocalAddress()).getPort();
            } catch (IOException e) {
                throw new IllegalStateException("Unable to determine the bound port.", e);
            }
        }

        Exception getFailure() {
            return failure;
        }

        List<byte[]> getReceivedRequests() {
            return receivedRequests;
        }

        private void run() {
            try {
                while (true) {
                    SocketChannel accepted = serverChannel.accept();
                    synchronized (closeLock) {
                        if (!serverChannel.isOpen()) {
                            accepted.close();

                            return; // The test closed the server while we were accepting.
                        }
                        connection = accepted;
                    }

                    try {
                        serve(accepted);
                    } finally {
                        accepted.close();
                    }
                }
            } catch (ClosedChannelException e) {
                // Closed by the test - not a failure.
            } catch (IOException e) {
                failure = e;
            }
        }

        private void serve(final SocketChannel accepted) throws IOException {
            byte[] request = readRequest(accepted);
            while (request != null && served < script.size()) {
                receivedRequests.add(request);
                Response response = script.get(served++);
                writeResponse(accepted, response);
                if (response.closeAfter) {
                    return;
                }
                request = readRequest(accepted);
            }
            // Script exhausted - keep reading until the peer closes so a keep-alive style
            // connection is not reset while the test is still asserting.
        }

        @Override
        public void close() throws IOException {
            synchronized (closeLock) {
                serverChannel.close();

                SocketChannel connection = this.connection;
                if (connection != null) {
                    connection.close();
                }
            }

            try {
                serverThread.join(CLOSE_JOIN_TIMEOUT_MILLIS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        /**
         * Read a complete request (these tests send GET requests without a message body so the
         * header block terminator also ends the request).
         *
         * @return the bytes of the request, or {@code null} where the client closed the connection.
         */
        private static byte[] readRequest(final SocketChannel channel) throws IOException {
            ByteArrayOutputStream request = new ByteArrayOutputStream();
            ByteBuffer readBuffer = ByteBuffer.allocate(1024);
            while (!endsWithTerminator(request)) {
                readBuffer.clear();
                int read = channel.read(readBuffer);
                if (read < 0) {
                    return null;
                }
                request.write(readBuffer.array(), 0, read);
            }

            return request.toByteArray();
        }

        private static boolean endsWithTerminator(final ByteArrayOutputStream request) {
            byte[] bytes = request.toByteArray();
            if (bytes.length < 4) {
                return false;
            }

            return bytes[bytes.length - 4] == '\r' && bytes[bytes.length - 3] == '\n'
                    && bytes[bytes.length - 2] == '\r' && bytes[bytes.length - 1] == '\n';
        }

        private void writeResponse(final SocketChannel channel, final Response response) throws IOException {
            int offset = 0;
            while (offset < response.bytes.length) {
                int length = Math.min(response.bytes.length - offset, fragmentSize);
                ByteBuffer fragment = ByteBuffer.wrap(response.bytes, offset, length);
                while (fragment.hasRemaining()) {
                    channel.write(fragment);
                }
                offset += length;
            }
        }
    }
}
