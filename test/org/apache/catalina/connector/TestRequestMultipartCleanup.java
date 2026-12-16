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
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;

/*
 * Tests that the temporary files created for uploaded parts are removed as
 * soon as multipart processing fails rather than being left for GC to clean
 * up. See CVE-2025-61795.
 */
public class TestRequestMultipartCleanup extends TomcatBaseTest {

    private static final String BOUNDARY = "----TomcatMultipartCleanupBoundary";

    private static final String ACCEPTED = "ACCEPTED";
    private static final String REJECTED = "REJECTED";


    /*
     * Both parts are written to disk and remain available to the application
     * while the request is processed.
     */
    @Test
    public void testPartsRetainedOnSuccess() throws Exception {
        startTomcat(-1);

        String result = doRequest();

        Assert.assertEquals(ACCEPTED + "-2", result);
    }


    /*
     * The upload is fully read and both parts are written to disk before the
     * non-file part trips maxPostSize. Both temporary files must be removed
     * immediately.
     */
    @Test
    public void testCleanupAfterMaxPostSizeExceeded() throws Exception {
        File location = startTomcat(10);

        String result = doRequest();

        Assert.assertEquals(REJECTED + "-0", result);
        String[] remaining = location.list();
        Assert.assertNotNull(remaining);
        Assert.assertEquals(Arrays.toString(remaining), 0, remaining.length);
    }


    private File startTomcat(int maxPostSize) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        if (maxPostSize >= 0) {
            tomcat.getConnector().setMaxPostSize(maxPostSize);
        }

        File location = Files.createTempDirectory(getTemporaryDirectory().toPath(), "multipart").toFile();
        addDeleteOnTearDown(location);

        Context ctx = tomcat.addContext("", TEMP_DIR);
        Wrapper w = Tomcat.addServlet(ctx, "upload", new CleanupServlet(location));
        // File size threshold of zero so every non-empty part is written to
        // disk
        w.setMultipartConfigElement(new MultipartConfigElement(location.getAbsolutePath(), -1, -1, 0));
        ctx.addServletMappingDecoded("/upload", "upload");

        tomcat.start();

        return location;
    }


    private String doRequest() throws IOException {
        char[] fileContent = new char[1000];
        Arrays.fill(fileContent, 'a');
        char[] dataContent = new char[100];
        Arrays.fill(dataContent, 'b');

        byte[] body = ("--" + BOUNDARY + "\r\n" +
                "Content-Disposition: form-data; name=\"file\"; filename=\"test.txt\"\r\n" +
                "Content-Type: text/plain\r\n" +
                "\r\n" +
                new String(fileContent) + "\r\n" +
                "--" + BOUNDARY + "\r\n" +
                "Content-Disposition: form-data; name=\"data\"\r\n" +
                "\r\n" +
                new String(dataContent) + "\r\n" +
                "--" + BOUNDARY + "--\r\n").getBytes(StandardCharsets.ISO_8859_1);

        URL url = new URL("http://localhost:" + getPort() + "/upload");
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);
        conn.setDoInput(true);
        conn.setUseCaches(false);
        conn.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + BOUNDARY);
        conn.setFixedLengthStreamingMode(body.length);

        try (OutputStream os = conn.getOutputStream()) {
            os.write(body);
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


    private static class CleanupServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final File location;

        CleanupServlet(File location) {
            this.location = location;
        }

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            PrintWriter pw = resp.getWriter();
            String outcome;
            try {
                req.getParts();
                outcome = ACCEPTED;
            } catch (IllegalStateException ise) {
                outcome = REJECTED;
            }
            // Count the temporary files left in the upload location while the
            // request is still being processed (i.e. before recycling and
            // before GC has had a chance to remove anything)
            String[] files = location.list();
            pw.print(outcome + "-" + (files == null ? -1 : files.length));
        }
    }
}
