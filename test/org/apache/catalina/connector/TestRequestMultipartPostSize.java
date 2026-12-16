/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.connector;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;

import javax.servlet.MultipartConfigElement;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;

/*
 * Tests the accounting of non-file multipart parts against maxPostSize. The
 * size of a part is a long and must not be truncated (overflow) when it is
 * added to the running total. See CVE-2025-52520.
 */
public class TestRequestMultipartPostSize extends TomcatBaseTest {

    private static final String BOUNDARY = "----TomcatMultipartPostSizeBoundary";

    private static final String ACCEPTED = "ACCEPTED";
    private static final String REJECTED = "REJECTED";


    @Test
    public void testNonFilePartWithinLimit() throws Exception {
        doTestSmallPart(1000, 100, ACCEPTED);
    }


    @Test
    public void testNonFilePartExceedsLimit() throws Exception {
        doTestSmallPart(10, 100, REJECTED);
    }


    /*
     * A single non-file part larger than Integer.MAX_VALUE. When the running
     * total was tracked as an int, the size wrapped to a negative value and
     * the maxPostSize check was bypassed.
     */
    @Test
    public void testNonFilePartSizeOverflow() throws Exception {
        long partSize = Integer.MAX_VALUE + 1024L;

        File location = startTomcat(-1);
        Assume.assumeTrue("Insufficient disk space for test",
                location.getUsableSpace() > 3 * partSize);

        String result = doRequest(partSize);

        // Default maxPostSize (2MB) must be enforced
        Assert.assertEquals(REJECTED, result);
    }


    private void doTestSmallPart(int maxPostSize, int partSize, String expected) throws Exception {
        startTomcat(maxPostSize);

        String result = doRequest(partSize);

        if (ACCEPTED.equals(expected)) {
            char[] value = new char[partSize];
            Arrays.fill(value, 'a');
            Assert.assertEquals(ACCEPTED + "-" + new String(value), result);
        } else {
            Assert.assertEquals(expected, result);
        }
    }


    private File startTomcat(int maxPostSize) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        if (maxPostSize >= 0) {
            tomcat.getConnector().setMaxPostSize(maxPostSize);
        }

        File location = Files.createTempDirectory(getTemporaryDirectory().toPath(), "multipart").toFile();
        addDeleteOnTearDown(location);

        Context ctx = tomcat.addContext("", TEMP_DIR);
        Wrapper w = Tomcat.addServlet(ctx, "upload", new PostSizeServlet());
        w.setMultipartConfigElement(new MultipartConfigElement(location.getAbsolutePath()));
        ctx.addServletMappingDecoded("/upload", "upload");

        tomcat.start();

        return location;
    }


    private String doRequest(long partSize) throws IOException {
        byte[] head = ("--" + BOUNDARY + "\r\n" +
                "Content-Disposition: form-data; name=\"data\"\r\n" +
                "\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] tail = ("\r\n--" + BOUNDARY + "--\r\n").getBytes(StandardCharsets.ISO_8859_1);

        URL url = new URL("http://localhost:" + getPort() + "/upload");
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);
        conn.setDoInput(true);
        conn.setUseCaches(false);
        conn.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + BOUNDARY);
        conn.setFixedLengthStreamingMode(head.length + partSize + tail.length);

        try (OutputStream os = conn.getOutputStream()) {
            os.write(head);
            byte[] buf = new byte[64 * 1024];
            Arrays.fill(buf, (byte) 'a');
            long remaining = partSize;
            while (remaining > 0) {
                int len = (int) Math.min(buf.length, remaining);
                os.write(buf, 0, len);
                remaining -= len;
            }
            os.write(tail);
        }

        int rc = conn.getResponseCode();
        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (InputStream is = conn.getInputStream()) {
            byte[] buf = new byte[8192];
            int read;
            while ((read = is.read(buf)) > 0) {
                baos.write(buf, 0, read);
            }
        } finally {
            conn.disconnect();
        }
        return new String(baos.toByteArray(), StandardCharsets.UTF_8).trim();
    }


    private static class PostSizeServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            PrintWriter pw = resp.getWriter();
            try {
                req.getParts();
            } catch (IllegalStateException ise) {
                pw.print(REJECTED);
                return;
            }
            pw.print(ACCEPTED + "-" + req.getParameter("data"));
        }
    }
}
