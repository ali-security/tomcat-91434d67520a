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
package org.apache.catalina.servlets;

import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import javax.servlet.ServletContext;

import org.junit.Assert;
import org.junit.Test;

import static org.apache.catalina.startup.SimpleHttpClient.CRLF;
import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * CVE-2025-24813: The temporary file used by a partial PUT must not be named
 * after the (attacker controlled) target path and must not be left behind in
 * the web application's temporary directory (where, for example, file based
 * session persistence stores session files).
 */
public class TestDefaultServletPartialPut extends TomcatBaseTest {

    private static final String START_TEXT = "Starting text";
    private static final String START_LEN = Integer.toString(START_TEXT.length());
    private static final String PATCH_TEXT = "Ending *";
    private static final String PATCH_LEN = Integer.toString(PATCH_TEXT.length());
    private static final String END_TEXT = "Ending * text";

    private static final long TIMEOUT_MILLIS = 10000;

    private File tempDocBase;
    private Context ctxt;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        tempDocBase = Files.createTempDirectory(getTemporaryDirectory().toPath(), "put").toFile();
    }


    @Override
    public void tearDown() throws Exception {
        try {
            super.tearDown();
        } finally {
            ExpandWar.deleteDir(tempDocBase, false);
        }
    }


    @Test
    public void testPartialPutTempFileRemoved() throws Exception {
        File tempDir = startTomcat();
        Set<String> before = listFiles(tempDir);

        PutClient putClient = new PutClient(getPort());

        // Full PUT
        putClient.setRequest(new String[] {
                "PUT /attack.session HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Content-Length: " + START_LEN + CRLF +
                CRLF +
                START_TEXT
        });
        putClient.connect();
        putClient.processRequest(false);
        Assert.assertTrue(putClient.isResponse201());
        putClient.disconnect();
        putClient.reset();

        // Partial PUT
        putClient.setRequest(new String[] {
                "PUT /attack.session HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Content-Range: bytes 0-" + PATCH_LEN + "/" + START_LEN + CRLF +
                "Content-Length: " + PATCH_LEN + CRLF +
                CRLF +
                PATCH_TEXT
        });
        putClient.connect();
        putClient.processRequest(false);
        Assert.assertTrue(putClient.isResponse204());
        putClient.disconnect();

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/attack.session", responseBody, null);
        Assert.assertEquals(200,  rc);
        Assert.assertEquals(END_TEXT, responseBody.toString());

        // The file name must not be derived from the request path
        Assert.assertFalse(new File(tempDir, ".attack.session").exists());
        // No temporary file may be left behind
        Assert.assertEquals(before, listFiles(tempDir));
    }


    @Test
    public void testPartialPutTempFileRemovedOnFailure() throws Exception {
        File tempDir = startTomcat();
        Set<String> before = listFiles(tempDir);

        PutClient putClient = new PutClient(getPort());

        // Partial PUT that sends less data than declared and then aborts
        putClient.setRequest(new String[] {
                "PUT /abort.session HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Content-Range: bytes 0-99/100" + CRLF +
                "Content-Length: 100" + CRLF +
                CRLF +
                PATCH_TEXT
        });
        putClient.connect();
        putClient.sendRequest();

        // Wait for the partial PUT to create its temporary file
        long end = System.currentTimeMillis() + TIMEOUT_MILLIS;
        Set<String> during = listFiles(tempDir);
        while (during.equals(before) && System.currentTimeMillis() < end) {
            Thread.sleep(50);
            during = listFiles(tempDir);
        }
        Assert.assertNotEquals("Partial PUT did not create a temporary file", before, during);
        Assert.assertFalse(new File(tempDir, ".abort.session").exists());

        // Abort the upload
        putClient.disconnect();

        // The temporary file must be removed
        end = System.currentTimeMillis() + TIMEOUT_MILLIS;
        Set<String> after = listFiles(tempDir);
        while (!after.equals(before) && System.currentTimeMillis() < end) {
            Thread.sleep(50);
            after = listFiles(tempDir);
        }
        Assert.assertEquals(before, after);

        // Nothing was written to the target resource
        Assert.assertFalse(new File(tempDocBase, "abort.session").exists());
    }


    private File startTomcat() throws Exception {
        // Configure a web app with a read/write default servlet
        Tomcat tomcat = getTomcatInstance();
        ctxt = tomcat.addContext("", tempDocBase.getAbsolutePath());

        Wrapper w = Tomcat.addServlet(ctxt, "default", DefaultServlet.class.getName());
        w.addInitParameter("readonly", "false");
        w.addInitParameter("allowPartialPut", "true");
        ctxt.addServletMappingDecoded("/", "default");

        tomcat.start();

        // Disable caching
        ctxt.getResources().setCachingAllowed(false);

        File tempDir = (File) ctxt.getServletContext().getAttribute(ServletContext.TEMPDIR);
        Assert.assertNotNull(tempDir);
        Assert.assertTrue(tempDir.isDirectory());
        return tempDir;
    }


    private static Set<String> listFiles(File dir) {
        Set<String> result = new HashSet<>();
        String[] names = dir.list();
        if (names != null) {
            result.addAll(Arrays.asList(names));
        }
        return result;
    }


    private static class PutClient extends SimpleHttpClient {

        public PutClient(int port) {
            setPort(port);
        }


        @Override
        public boolean isResponseBodyOK() {
            return false;
        }
    }
}
