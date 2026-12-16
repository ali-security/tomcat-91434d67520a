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
package org.apache.catalina.webresources;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.WebResource;
import org.apache.catalina.WebResourceLockSet;
import org.apache.catalina.WebResourceLockSet.ResourceLock;
import org.apache.catalina.startup.ExpandWar;

/*
 * CVE-2024-50379: Concurrent reads and writes (e.g. HTTP GET and PUT / DELETE
 * via the DefaultServlet) of the same resource, using paths that differ only
 * in case, must be serialised so a reader can never observe a partially
 * written resource on a case insensitive file system.
 */
public class TestDirResourceSetLocking {

    private static final long TIMEOUT_MILLIS = 10000;

    private static Path tempDir;
    private static File baseDir;

    @BeforeClass
    public static void before() throws IOException {
        tempDir = Files.createTempDirectory("test", new FileAttribute[0]);
        baseDir = new File(tempDir.toFile(), "base");
        Assert.assertTrue(baseDir.mkdirs());
    }

    @AfterClass
    public static void after() {
        ExpandWar.delete(tempDir.toFile());
    }


    @Test
    public void testDirResourceSetIsLockSet() {
        Assert.assertTrue(createResourceSet() instanceof WebResourceLockSet);
    }


    @Test
    public void testGetBlockedByConcurrentPut() throws Exception {
        doTestGetBlockedByConcurrentPut("/race-01.txt", "/race-01.txt");
    }


    @Test
    public void testGetBlockedByConcurrentPutDifferentCase() throws Exception {
        doTestGetBlockedByConcurrentPut("/race-02.txt", "/RACE-02.TXT");
    }


    @Test
    public void testGetBlockedByConcurrentPutMixedCase() throws Exception {
        doTestGetBlockedByConcurrentPut("/Race-03.Jsp", "/race-03.jSP");
    }


    @Test
    public void testPutBlockedByConcurrentGet() throws Exception {
        final DirResourceSet resourceSet = createResourceSet();

        ResourceLock readLock = resourceSet.lockForRead("/PUT-01.TXT");
        final AtomicBoolean writeResult = new AtomicBoolean(false);
        Thread writer = new Thread() {
            @Override
            public void run() {
                writeResult.set(resourceSet.write("/put-01.txt", new ByteArrayInputStream(
                        "data".getBytes(StandardCharsets.UTF_8)), false));
            }
        };
        try {
            writer.start();
            waitForParkedOrTerminated(writer);
            Assert.assertTrue("Write was not blocked by the read lock", writer.isAlive());
            Assert.assertFalse(new File(baseDir, "put-01.txt").exists());
        } finally {
            resourceSet.unlockForRead(readLock);
        }
        writer.join(TIMEOUT_MILLIS);
        Assert.assertFalse(writer.isAlive());
        Assert.assertTrue(writeResult.get());
        Assert.assertTrue(new File(baseDir, "put-01.txt").isFile());
    }


    @Test
    public void testDeleteBlockedByConcurrentGet() throws Exception {
        final DirResourceSet resourceSet = createResourceSet();
        Assert.assertTrue(resourceSet.write("/delete-01.txt", new ByteArrayInputStream(
                "data".getBytes(StandardCharsets.UTF_8)), false));
        final WebResource resource = resourceSet.getResource("/delete-01.txt");
        Assert.assertTrue(resource.exists());

        ResourceLock readLock = resourceSet.lockForRead("/Delete-01.TXT");
        final AtomicBoolean deleteResult = new AtomicBoolean(false);
        Thread deleter = new Thread() {
            @Override
            public void run() {
                deleteResult.set(resource.delete());
            }
        };
        try {
            deleter.start();
            waitForParkedOrTerminated(deleter);
            Assert.assertTrue("Delete was not blocked by the read lock", deleter.isAlive());
            Assert.assertTrue(new File(baseDir, "delete-01.txt").exists());
        } finally {
            resourceSet.unlockForRead(readLock);
        }
        deleter.join(TIMEOUT_MILLIS);
        Assert.assertFalse(deleter.isAlive());
        Assert.assertTrue(deleteResult.get());
        Assert.assertFalse(new File(baseDir, "delete-01.txt").exists());
    }


    @Test
    public void testLockKey() {
        DirResourceSet resourceSet = createResourceSet();

        ResourceLock lock1 = resourceSet.lockForRead("/Dir/../Key.TXT");
        ResourceLock lock2 = resourceSet.lockForRead("/key.txt");
        try {
            Assert.assertSame(lock1, lock2);
            Assert.assertEquals("/key.txt", lock1.key);
            Assert.assertEquals(2, lock1.count.get());
        } finally {
            resourceSet.unlockForRead(lock2);
            resourceSet.unlockForRead(lock1);
        }
        Assert.assertEquals(0, lock1.count.get());

        // Unused locks are not retained
        ResourceLock lock3 = resourceSet.lockForWrite("/KEY.txt");
        try {
            Assert.assertNotSame(lock1, lock3);
            Assert.assertEquals("/key.txt", lock3.key);
        } finally {
            resourceSet.unlockForWrite(lock3);
        }
        Assert.assertEquals(0, lock3.count.get());
    }


    private void doTestGetBlockedByConcurrentPut(final String writePath, final String readPath)
            throws Exception {
        final DirResourceSet resourceSet = createResourceSet();
        final BlockingInputStream is = new BlockingInputStream();
        final AtomicBoolean writeResult = new AtomicBoolean(false);

        Thread writer = new Thread() {
            @Override
            public void run() {
                writeResult.set(resourceSet.write(writePath, is, false));
            }
        };
        writer.start();
        try {
            Assert.assertTrue(is.awaitReadStarted());

            // A write of writePath is now in progress
            final AtomicReference<WebResource> readResult = new AtomicReference<>();
            Thread reader = new Thread() {
                @Override
                public void run() {
                    readResult.set(resourceSet.getResource(readPath));
                }
            };
            reader.start();

            waitForParkedOrTerminated(reader);
            Assert.assertTrue("Read of [" + readPath + "] was not blocked by the write of [" +
                    writePath + "]", reader.isAlive());
            Assert.assertNull(readResult.get());

            is.release();
            writer.join(TIMEOUT_MILLIS);
            reader.join(TIMEOUT_MILLIS);
            Assert.assertFalse(writer.isAlive());
            Assert.assertFalse(reader.isAlive());
            Assert.assertTrue(writeResult.get());
            Assert.assertNotNull(readResult.get());
        } finally {
            is.release();
            writer.join(TIMEOUT_MILLIS);
        }
    }


    private static DirResourceSet createResourceSet() {
        TesterWebResourceRoot root = new TesterWebResourceRoot();
        DirResourceSet resourceSet = new DirResourceSet(root, "/", baseDir.getAbsolutePath(), "/");
        resourceSet.setReadOnly(false);
        root.setMainResources(resourceSet);
        return resourceSet;
    }


    /*
     * Waits until the thread either completes or parks waiting for a lock.
     */
    private static void waitForParkedOrTerminated(Thread t) throws InterruptedException {
        long end = System.currentTimeMillis() + TIMEOUT_MILLIS;
        while (System.currentTimeMillis() < end) {
            Thread.State state = t.getState();
            if (state == Thread.State.TERMINATED || state == Thread.State.WAITING) {
                return;
            }
            Thread.sleep(10);
        }
    }


    /*
     * Simulates a slow upload: returns some data and then blocks until
     * released.
     */
    private static class BlockingInputStream extends InputStream {

        private final CountDownLatch readStarted = new CountDownLatch(1);
        private final CountDownLatch released = new CountDownLatch(1);
        private boolean dataSent = false;

        @Override
        public int read() throws IOException {
            byte[] b = new byte[1];
            int len = read(b, 0, 1);
            if (len == -1) {
                return -1;
            }
            return b[0] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) {
                return 0;
            }
            if (!dataSent) {
                dataSent = true;
                b[off] = 'x';
                readStarted.countDown();
                return 1;
            }
            try {
                released.await(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
            return -1;
        }

        boolean awaitReadStarted() throws InterruptedException {
            return readStarted.await(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        }

        void release() {
            released.countDown();
        }
    }
}
