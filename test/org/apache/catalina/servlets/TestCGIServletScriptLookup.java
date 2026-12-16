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
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.WebResourceRoot;
import org.apache.catalina.Wrapper;
import org.apache.catalina.authenticator.BasicAuthenticator;
import org.apache.catalina.realm.NullRealm;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.catalina.webresources.StandardRoot;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.compat.JrePlatform;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;

/*
 * CGI scripts must be located via the web application resources so that the
 * same checks (case sensitivity, symbolic links, etc.) are applied as for any
 * other static resource. See CVE-2025-46701.
 */
public class TestCGIServletScriptLookup extends TomcatBaseTest {

    private static final String MARKER = "CGI-SCRIPT-EXECUTED";

    private static final String SCRIPT =
            "#!/bin/sh\n" +
            "echo \"Content-Type: text/plain\"\n" +
            "echo \"\"\n" +
            "echo \"" + MARKER + "\"\n";


    @Test
    public void testScriptFound() throws Exception {
        Assume.assumeFalse("Test requires /bin/sh", JrePlatform.IS_WINDOWS);

        File docBase = createDocBase();
        writeScript(new File(docBase, "WEB-INF/cgi/test.sh"));

        startTomcat(docBase, null, false);

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/test.sh", res, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertTrue(res.toString(), res.toString().contains(MARKER));
    }


    @Test
    public void testScriptFoundWithPathInfo() throws Exception {
        Assume.assumeFalse("Test requires /bin/sh", JrePlatform.IS_WINDOWS);

        File docBase = createDocBase();
        writeScript(new File(docBase, "WEB-INF/cgi/sub/test.sh"));

        startTomcat(docBase, null, false);

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/sub/test.sh/extra/path", res, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertTrue(res.toString(), res.toString().contains(MARKER));
    }


    @Test
    public void testScriptInArchiveExtracted() throws Exception {
        Assume.assumeFalse("Test requires /bin/sh", JrePlatform.IS_WINDOWS);

        File docBase = createDocBase();
        Assert.assertTrue(new File(docBase, "WEB-INF/cgi").mkdirs());

        File jarDir = Files.createTempDirectory(getTemporaryDirectory().toPath(), "cgi-jar").toFile();
        addDeleteOnTearDown(jarDir);
        File jar = new File(jarDir, "scripts.jar");
        try (JarOutputStream jos = new JarOutputStream(new FileOutputStream(jar))) {
            jos.putNextEntry(new JarEntry("packed.sh"));
            jos.write(SCRIPT.getBytes(StandardCharsets.ISO_8859_1));
            jos.closeEntry();
        }

        startTomcat(docBase, jar, false);

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/jar/packed.sh", res, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertTrue(res.toString(), res.toString().contains(MARKER));
    }


    @Test
    public void testScriptNotFound() throws Exception {
        File docBase = createDocBase();
        Assert.assertTrue(new File(docBase, "WEB-INF/cgi").mkdirs());

        startTomcat(docBase, null, false);

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/missing.sh", res, null);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
    }


    /*
     * Security constraint on the script is case sensitive. On a case
     * insensitive file system, requesting the script with a different case
     * must not bypass the constraint by executing the script.
     */
    @Test
    public void testCaseInsensitiveRequestDoesNotBypassConstraint() throws Exception {
        File docBase = createDocBase();
        writeScript(new File(docBase, "WEB-INF/cgi/test.sh"));

        startTomcat(docBase, null, true);

        // Protected by the security constraint (no roles permitted)
        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/test.sh", res, null);
        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, rc);
        Assert.assertFalse(res.toString(), res.toString().contains(MARKER));

        // Different case - not matched by the constraint, must not be found
        res.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/TEST.SH", res, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(res.toString(), res.toString().contains(MARKER));

        res.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/Test.sh", res, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(res.toString(), res.toString().contains(MARKER));
    }


    /*
     * The CGI servlet must not execute a script that the web application
     * resources would refuse to serve, such as a symbolic link to a file
     * outside of the web application when linking is not allowed.
     */
    @Test
    public void testSymlinkToScriptOutsideWebappNotExecuted() throws Exception {
        Assume.assumeFalse("Test requires /bin/sh", JrePlatform.IS_WINDOWS);

        File docBase = createDocBase();
        File cgiDir = new File(docBase, "WEB-INF/cgi");
        Assert.assertTrue(cgiDir.mkdirs());

        File outside = Files.createTempDirectory(getTemporaryDirectory().toPath(), "cgi-outside").toFile();
        addDeleteOnTearDown(outside);
        File target = new File(outside, "outside.sh");
        writeScript(target);

        File link = new File(cgiDir, "link.sh");
        try {
            Files.createSymbolicLink(link.toPath(), target.toPath());
        } catch (IOException | UnsupportedOperationException e) {
            Assume.assumeNoException("Symbolic links not supported", e);
        }

        startTomcat(docBase, null, false);

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/link.sh", res, null);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(res.toString(), res.toString().contains(MARKER));
    }


    private File createDocBase() throws IOException {
        File docBase = Files.createTempDirectory(getTemporaryDirectory().toPath(), "cgi").toFile();
        addDeleteOnTearDown(docBase);
        return docBase;
    }


    private static void writeScript(File script) throws IOException {
        File parent = script.getParentFile();
        if (!parent.isDirectory()) {
            Assert.assertTrue(parent.mkdirs());
        }
        Files.write(script.toPath(), SCRIPT.getBytes(StandardCharsets.ISO_8859_1));
    }


    private void startTomcat(File docBase, File scriptJar, boolean protect) throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", docBase.getAbsolutePath());
        // CGIServlet is a restricted class
        ctx.setPrivileged(true);

        if (scriptJar != null) {
            ctx.setResources(new StandardRoot(ctx));
            ctx.getResources().createWebResourceSet(WebResourceRoot.ResourceSetType.POST,
                    "/WEB-INF/cgi/jar", scriptJar.getAbsolutePath(), null, "/");
        }

        Wrapper w = Tomcat.addServlet(ctx, "cgi", CGIServlet.class.getName());
        w.addInitParameter("cgiPathPrefix", "WEB-INF/cgi");
        w.addInitParameter("executable", "/bin/sh");
        ctx.addServletMappingDecoded("/cgi-bin/*", "cgi");

        if (protect) {
            LoginConfig loginConfig = new LoginConfig();
            loginConfig.setAuthMethod("BASIC");
            ctx.setLoginConfig(loginConfig);
            ctx.getPipeline().addValve(new BasicAuthenticator());
            ctx.setRealm(new NullRealm());

            SecurityCollection collection = new SecurityCollection();
            collection.addPatternDecoded("/cgi-bin/test.sh");
            SecurityConstraint constraint = new SecurityConstraint();
            constraint.setAuthConstraint(true);
            constraint.addCollection(collection);
            ctx.addConstraint(constraint);
        }

        tomcat.start();
    }
}
