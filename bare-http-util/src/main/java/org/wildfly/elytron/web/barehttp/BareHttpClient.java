/*
 * JBoss, Home of Professional Open Source
 *
 * Copyright 2025 Red Hat, Inc. and/or its affiliates.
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

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/**
 * Client for sending and receiving bare HTTP messages.
 *
 * @author <a href="mailto:darran.lofthouse@jboss.com">Darran Lofthouse</a>
 */
public class BareHttpClient {

    BareHttpClient() {
    }

    public Target target(final String hostName, final int port) {
        return new Target(hostName, port);
    }

    public static Builder builder() {
        return new Builder();
    }

    public class Target {

        private final InetSocketAddress address;
        private final Map<String, String> cookies = new HashMap<>();
        private SocketChannel socketChannel;
        private byte[] pendingResponseBytes;

        Target(final String hostName, final int port) {
            address = new InetSocketAddress(hostName, port);
        }

        public String getHost() {
            return address.getHostName() + ":" + address.getPort();
        }

        /**
         * Create a new connection to the target server.
         *
         * @return {@code true} if a new connection was created, {@code false} otherwise.
         * @throws IOException
         */
        boolean connect() throws IOException {
            if (isConnected()) {
                return false; // As in we are reusing the current connection.
            }

            socketChannel = SocketChannel.open(address);

            return socketChannel.isConnected();
        }

        void setCookie(final String cookieName, final String cookieValue) {
            cookies.put(cookieName, cookieValue);
        }

        Map<String, String> getCookies() {
            return cookies;
        }

        public boolean hasCookie(final String cookieName) {
            return cookies.containsKey(cookieName);
        }

        void close() throws IOException {
            if (isConnected()) {
                socketChannel.close();
                socketChannel = null;
            }

            pendingResponseBytes = null; // Any pending bytes belonged to the connection that just closed.
        }

        BareHttpResponse sendAndReceive(final ByteBuffer request) throws IOException {
            if (!isConnected()) {
                throw new IOException("Connection is not open.");
            }

            while (request.hasRemaining()) {
                socketChannel.write(request);
            }

            RawResponse rawResponse = new RawResponse(socketChannel, pendingResponseBytes);
            pendingResponseBytes = null;

            int headerEnd = readHeaderBlock(rawResponse);
            if (headerEnd < 0) {
                return null; // The connection was closed before any response was received.
            }

            BareHttpResponse.Builder responseBuilder = parseHeaderBlock(rawResponse, headerEnd);
            responseBuilder.setMessageBody(readMessageBody(rawResponse, headerEnd, responseBuilder));

            int responseEnd = rawResponse.getResponseEnd();
            if (responseEnd < rawResponse.available()) {
                // Bytes received beyond this response belong to the next response where the
                // connection is reused - retain them so the connection is not corrupted.
                pendingResponseBytes = rawResponse.range(responseEnd, rawResponse.available());
            }

            return responseBuilder.build();
        }

        /**
         * Read from the connection until the complete response header block has arrived.
         *
         * @return the index within the raw response just past the header block terminator, or {@code -1}
         *         where the connection was closed before any response was received.
         */
        private int readHeaderBlock(final RawResponse rawResponse) throws IOException {
            int headerEnd = rawResponse.findHeaderEnd();
            while (headerEnd < 0) {
                if (!rawResponse.readMore()) {
                    close(); // The connection is closed - it can not be reused.
                    if (rawResponse.available() == 0) {
                        return -1;
                    }

                    throw new IOException("Truncated response: connection closed before the header block completed.");
                }

                headerEnd = rawResponse.findHeaderEnd();
            }

            return headerEnd;
        }

        /**
         * Parse the status line and the headers of the now complete response header block.
         */
        private BareHttpResponse.Builder parseHeaderBlock(final RawResponse rawResponse, final int headerEnd) {
            BareHttpResponse.Builder responseBuilder = null;

            int lineStart = 0;
            while (lineStart < headerEnd - 2) { // The final CRLF of the terminator does not terminate a line.
                int lineEnd = rawResponse.findCrLf(lineStart);
                String line = rawResponse.rangeAsString(lineStart, lineEnd);
                if (responseBuilder == null) {
                    responseBuilder = BareHttpResponse.builder(this, line);
                } else {
                    responseBuilder.processHeader(line);
                }

                lineStart = lineEnd + 2;
            }

            return responseBuilder;
        }

        /**
         * Read the remainder of the response per its framing and return the message body.
         */
        private String readMessageBody(final RawResponse rawResponse, final int headerEnd,
                final BareHttpResponse.Builder responseBuilder) throws IOException {
            if (responseBuilder.getStatusCode() == 204 || responseBuilder.getStatusCode() == 304) {
                // These status codes can not carry a message body so the response is complete once the
                // header block has arrived.
                rawResponse.setResponseEnd(headerEnd);

                return "";
            }

            if (responseBuilder.isChunkedEncoding()) {
                return readChunkedMessageBody(rawResponse, headerEnd);
            }

            int contentLength = responseBuilder.getContentLength();
            if (contentLength < -1) {
                // An explicit negative Content-Length is invalid, only the unset value is treated as
                // a response without framing headers.
                throw new IOException("Invalid Content-Length header: " + contentLength);
            }

            if (contentLength >= 0) {
                return readFixedLengthMessageBody(rawResponse, headerEnd, contentLength);
            }

            // No framing headers - the message body continues until the connection is closed.
            return readUnframedMessageBody(rawResponse, headerEnd);
        }

        private String readFixedLengthMessageBody(final RawResponse rawResponse, final int headerEnd,
                final int contentLength) throws IOException {
            long bodyEnd = headerEnd + (long) contentLength;
            while (rawResponse.available() < bodyEnd) {
                requireMore(rawResponse, "the message body");
            }

            int bodyEndIndex = (int) bodyEnd; // Safe - the loop only exits with bodyEnd <= available().

            rawResponse.setResponseEnd(bodyEndIndex);

            return rawResponse.rangeAsString(headerEnd, bodyEndIndex);
        }

        private String readChunkedMessageBody(final RawResponse rawResponse, final int headerEnd) throws IOException {
            StringBuilder messageBody = new StringBuilder();
            int position = headerEnd;

            while (true) {
                int sizeLineEnd = rawResponse.findCrLf(position);
                if (sizeLineEnd < 0) {
                    requireMore(rawResponse, "the chunk size line");
                    continue;
                }

                int chunkSize = parseChunkSize(rawResponse.rangeAsString(position, sizeLineEnd));
                position = sizeLineEnd + 2;

                if (chunkSize == 0) {
                    position = skipTrailerSection(rawResponse, position);

                    rawResponse.setResponseEnd(position);

                    return messageBody.toString();
                }

                long chunkEnd = position + (long) chunkSize + 2; // The chunk data is followed by a CRLF.
                while (rawResponse.available() < chunkEnd) {
                    requireMore(rawResponse, "the chunk data");
                }

                messageBody.append(rawResponse.rangeAsString(position, position + chunkSize));
                position = (int) chunkEnd;
            }
        }

        /**
         * Skip the trailer section that follows the final zero length chunk, up to and including the
         * empty line that terminates it. Trailer headers are not exposed by this client.
         */
        private int skipTrailerSection(final RawResponse rawResponse, final int position) throws IOException {
            int lineStart = position;
            while (true) {
                int lineEnd = rawResponse.findCrLf(lineStart);
                if (lineEnd < 0) {
                    requireMore(rawResponse, "the end of the chunked message body");
                    continue;
                }

                if (lineEnd == lineStart) { // The empty line that terminates the trailer section.
                    return lineStart + 2;
                }

                lineStart = lineEnd + 2;
            }
        }

        private String readUnframedMessageBody(final RawResponse rawResponse, final int headerEnd) throws IOException {
            while (rawResponse.readMore()) {
            }

            close(); // The connection closed to delimit the message body - it can not be reused.

            rawResponse.setResponseEnd(rawResponse.available());

            return rawResponse.rangeAsString(headerEnd, rawResponse.available());
        }

        private static int parseChunkSize(final String chunkSizeLine) {
            int extensionStart = chunkSizeLine.indexOf(';');
            String chunkSize = (extensionStart >= 0 ? chunkSizeLine.substring(0, extensionStart) : chunkSizeLine).trim();

            for (int i = 0; i < chunkSize.length(); i++) {
                char current = chunkSize.charAt(i);
                boolean hexDigit = (current >= '0' && current <= '9')
                        || (current >= 'a' && current <= 'f')
                        || (current >= 'A' && current <= 'F');
                if (!hexDigit) {
                    throw new NumberFormatException("Invalid chunk size: \"" + chunkSizeLine + "\"");
                }
            }

            return Integer.parseInt(chunkSize, 16);
        }

        private void requireMore(final RawResponse rawResponse, final String expected) throws IOException {
            if (!rawResponse.readMore()) {
                close(); // The connection is closed - it can not be reused.

                throw new IOException("Truncated response: connection closed before " + expected + " completed.");
            }
        }

        public boolean isConnected() {
            return socketChannel != null && socketChannel.isConnected();
        }

        public BareHttpRequest.Builder buildRequest(final String path) {
            return BareHttpRequest.builder(this, path);
        }

    }

    /**
     * The raw bytes of a response as received from the server, accumulated by blocking reads until
     * the complete response has arrived.
     *
     * Bytes received beyond the end of a response are retained by the {@link Target} and passed back
     * in through the constructor for the next response where a connection is reused.
     */
    private static class RawResponse {

        /**
         * Initial capacity of the accumulation buffer. The buffer grows by doubling each time it
         * fills, so this is a starting size rather than a limit on the response size.
         */
        private static final int INITIAL_BUFFER_SIZE = 8192;
        private static final int MAX_BUFFER_SIZE = Integer.MAX_VALUE - 8;

        private final SocketChannel channel;
        private byte[] buffer;
        private int length = 0;
        private int headerScanned = 0; // Resume point of the scan for the header block terminator.
        private int lineScanned = 0; // Resume point of the most recent scan for a CRLF.
        private int responseEnd = -1;

        RawResponse(final SocketChannel channel, final byte[] pendingBytes) {
            this.channel = channel;
            if (pendingBytes != null && pendingBytes.length > 0) {
                this.buffer = pendingBytes;
                this.length = pendingBytes.length;
            } else {
                this.buffer = new byte[INITIAL_BUFFER_SIZE];
            }
        }

        /**
         * Append a single blocking read to the accumulation.
         *
         * @return {@code true} where at least one further byte was read, {@code false} where the peer
         *         closed the connection.
         */
        boolean readMore() throws IOException {
            if (length == buffer.length) {
                // Doubling keeps the total copy cost linear in the response size (about twice the
                // final size overall) - the same growth strategy used by ArrayList.
                int grownLength = buffer.length >= MAX_BUFFER_SIZE / 2 ? MAX_BUFFER_SIZE : buffer.length * 2;
                if (grownLength <= buffer.length) {
                    throw new IOException("Response exceeds the maximum supported size of " + MAX_BUFFER_SIZE + " bytes.");
                }

                buffer = Arrays.copyOf(buffer, grownLength);
            }

            int read = channel.read(ByteBuffer.wrap(buffer, length, buffer.length - length));
            if (read < 0) {
                return false;
            }

            length += read;

            return true;
        }

        int available() {
            return length;
        }

        int getResponseEnd() {
            return responseEnd;
        }

        void setResponseEnd(final int responseEnd) {
            this.responseEnd = responseEnd;
        }

        /**
         * The index just past the CRLF that terminates the empty line following the response headers,
         * or {@code -1} where the complete terminator has not yet arrived.
         */
        int findHeaderEnd() {
            for (int i = headerScanned; i + 4 <= length; i++) {
                if (buffer[i] == '\r' && buffer[i + 1] == '\n' && buffer[i + 2] == '\r' && buffer[i + 3] == '\n') {
                    return i + 4;
                }
            }

            headerScanned = Math.max(0, length - 3);

            return -1;
        }

        /**
         * The index of the CR of the first CRLF at or after {@code from}, or {@code -1} where the
         * complete CRLF has not yet arrived.
         */
        int findCrLf(final int from) {
            for (int i = Math.max(from, lineScanned); i + 2 <= length; i++) {
                if (buffer[i] == '\r' && buffer[i + 1] == '\n') {
                    lineScanned = 0;

                    return i;
                }
            }

            lineScanned = Math.max(Math.max(lineScanned, from), length - 1);

            return -1;
        }

        byte[] range(final int start, final int end) {
            return Arrays.copyOfRange(buffer, start, end);
        }

        String rangeAsString(final int start, final int end) {
            return new String(buffer, start, end - start, StandardCharsets.UTF_8);
        }
    }


    public static class Builder {

        Builder() {
        }

        public BareHttpClient build() {
            return new BareHttpClient();
        }

    }
}
