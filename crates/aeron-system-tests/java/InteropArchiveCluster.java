import io.aeron.Aeron;
import io.aeron.ExclusivePublication;
import io.aeron.FragmentAssembler;
import io.aeron.Image;
import io.aeron.Publication;
import io.aeron.Subscription;
import io.aeron.archive.Archive;
import io.aeron.archive.ArchiveThreadingMode;
import io.aeron.archive.ArchivingMediaDriver;
import io.aeron.archive.client.AeronArchive;
import io.aeron.archive.codecs.SourceLocation;
import io.aeron.archive.status.RecordingPos;
import io.aeron.cluster.ClusteredMediaDriver;
import io.aeron.cluster.ConsensusModule;
import io.aeron.cluster.client.AeronCluster;
import io.aeron.cluster.client.EgressListener;
import io.aeron.cluster.codecs.CloseReason;
import io.aeron.cluster.service.ClientSession;
import io.aeron.cluster.service.Cluster;
import io.aeron.cluster.service.ClusteredService;
import io.aeron.cluster.service.ClusteredServiceContainer;
import io.aeron.driver.MediaDriver;
import io.aeron.driver.ThreadingMode;
import io.aeron.logbuffer.Header;
import io.aeron.security.AuthorisationService;
import org.agrona.BufferUtil;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.UnsafeBuffer;

import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

public final class InteropArchiveCluster
{
    private static final int PAYLOAD_LEN = 64;

    public static void main(final String[] args) throws Exception
    {
        if (args.length < 1)
        {
            throw new IllegalArgumentException(
                "usage: InteropArchiveCluster <archive-server|archive-client|cluster-server|cluster-client> ...");
        }
        switch (args[0])
        {
            case "archive-server":
                runArchiveServer(args);
                break;
            case "archive-client":
                runArchiveClient(args);
                break;
            case "cluster-server":
                runClusterServer(args);
                break;
            case "cluster-client":
                runClusterClient(args);
                break;
            default:
                throw new IllegalArgumentException("unknown mode: " + args[0]);
        }
    }

    private static void writeMarker(final Path marker) throws Exception
    {
        final Path tmp = Paths.get(marker.toString() + ".tmp");
        Files.writeString(tmp, "ok\n");
        Files.move(tmp, marker, StandardCopyOption.REPLACE_EXISTING);
    }

    private static void runArchiveServer(final String[] args) throws Exception
    {
        final String aeronDir = args[1];
        final Path archiveDir = Paths.get(args[2]);
        final String controlEndpoint = args[3];
        final String replicationEndpoint = args[4];
        final Path readyFile = Paths.get(args[5]);
        final Path stopFile = Paths.get(args[6]);

        final MediaDriver.Context driverCtx = new MediaDriver.Context()
            .aeronDirectoryName(aeronDir)
            .threadingMode(ThreadingMode.SHARED)
            .ipcTermBufferLength(64 * 1024)
            .publicationTermBufferLength(64 * 1024)
            .dirDeleteOnStart(true)
            .dirDeleteOnShutdown(true);

        final Archive.Context archiveCtx = new Archive.Context()
            .aeronDirectoryName(aeronDir)
            .archiveDir(archiveDir.toFile())
            .threadingMode(ArchiveThreadingMode.SHARED)
            .segmentFileLength(128 * 1024)
            .controlChannel("aeron:udp?endpoint=" + controlEndpoint)
            .controlChannelEnabled(true)
            .localControlChannel("aeron:ipc")
            .replicationChannel("aeron:udp?endpoint=" + replicationEndpoint)
            .recordingEventsEnabled(false)
            .authorisationServiceSupplier(() -> AuthorisationService.ALLOW_ALL)
            .deleteArchiveOnStart(true);

        try (ArchivingMediaDriver ignored = ArchivingMediaDriver.launch(driverCtx, archiveCtx))
        {
            writeMarker(readyFile);
            while (!Files.exists(stopFile))
            {
                Thread.sleep(20);
            }
        }
    }

    private static void runArchiveClient(final String[] args) throws Exception
    {
        final String aeronDir = args[1];
        final int streamId = Integer.parseInt(args[2]);
        final int replayStreamId = Integer.parseInt(args[3]);
        final int messages = Integer.parseInt(args[4]);
        final Path doneFile = Paths.get(args[5]);

        final AeronArchive.Context ctx = new AeronArchive.Context()
            .aeronDirectoryName(aeronDir)
            .controlRequestChannel("aeron:ipc")
            .controlResponseChannel("aeron:ipc")
            .messageTimeoutNs(TimeUnit.SECONDS.toNanos(15));

        try (AeronArchive archive = AeronArchive.connect(ctx))
        {
            final Aeron aeron = archive.context().aeron();
            final long subId = archive.startRecording("aeron:ipc", streamId, SourceLocation.LOCAL);
            final long recordingId;
            final long lastPos;

            try (ExclusivePublication pub = aeron.addExclusivePublication("aeron:ipc", streamId))
            {
                final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
                while (!pub.isConnected())
                {
                    if (System.nanoTime() >= deadline)
                    {
                        throw new IllegalStateException("timed out waiting for Java archive publication");
                    }
                    Thread.sleep(2);
                }

                int counterId;
                while ((counterId = RecordingPos.findCounterIdBySession(
                    aeron.countersReader(), pub.sessionId(), archive.archiveId())) == Aeron.NULL_VALUE)
                {
                    if (System.nanoTime() >= deadline)
                    {
                        throw new IllegalStateException("timed out waiting for RecordingPos counter");
                    }
                    Thread.sleep(2);
                }
                recordingId = RecordingPos.getRecordingId(aeron.countersReader(), counterId);

                final UnsafeBuffer buf = new UnsafeBuffer(BufferUtil.allocateDirectAligned(PAYLOAD_LEN, 8));
                for (int i = 8; i < PAYLOAD_LEN; i++)
                {
                    buf.putByte(i, (byte) 0xA5);
                }

                long pos = 0;
                for (long seq = 0; seq < messages; seq++)
                {
                    buf.putLong(0, seq, ByteOrder.LITTLE_ENDIAN);
                    while ((pos = pub.offer(buf, 0, PAYLOAD_LEN)) < 0)
                    {
                        if (System.nanoTime() >= deadline)
                        {
                            throw new IllegalStateException("timed out offering archive seq=" + seq);
                        }
                        Thread.onSpinWait();
                    }
                }
                lastPos = pos;

                while (archive.getRecordingPosition(recordingId) < lastPos)
                {
                    if (System.nanoTime() >= deadline)
                    {
                        throw new IllegalStateException("timed out waiting for recording position " + lastPos);
                    }
                    Thread.sleep(2);
                }
            }

            final long stopDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
            while (archive.getStopPosition(recordingId) != lastPos)
            {
                if (System.nanoTime() >= stopDeadline)
                {
                    throw new IllegalStateException("timed out waiting for stop position " + lastPos);
                }
                Thread.sleep(2);
            }
            archive.stopRecording(subId);

            final long[] listedStop = {-1L};
            final int count = archive.listRecording(
                recordingId,
                (ctrlId, corrId, recId, startTs, stopTs, startPos, stopPos,
                    initTid, segLen, termLen, mtuLen, sessId, strId, stripped, orig, srcId) ->
                {
                    if (recId == recordingId)
                    {
                        listedStop[0] = stopPos;
                    }
                });
            if (count != 1 || listedStop[0] != lastPos)
            {
                throw new IllegalStateException(
                    "listRecording mismatch: count=" + count + " stopPos=" + listedStop[0] + " expected=" + lastPos);
            }

            try (Subscription replaySub = archive.replay(recordingId, 0L, lastPos, "aeron:ipc", replayStreamId))
            {
                final long[] nextSeq = {0L};
                final FragmentAssembler asm = new FragmentAssembler(
                    (final DirectBuffer buffer, final int offset, final int length, final Header header) ->
                    {
                        if (length != PAYLOAD_LEN)
                        {
                            throw new IllegalStateException("replay length mismatch: " + length);
                        }
                        final long seq = buffer.getLong(offset, ByteOrder.LITTLE_ENDIAN);
                        if (seq != nextSeq[0])
                        {
                            throw new IllegalStateException(
                                "replay seq mismatch: expected=" + nextSeq[0] + " actual=" + seq);
                        }
                        for (int i = 8; i < length; i++)
                        {
                            if (buffer.getByte(offset + i) != (byte) 0xA5)
                            {
                                throw new IllegalStateException("replay body corruption at seq=" + seq);
                            }
                        }
                        nextSeq[0]++;
                    });

                final long replayDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
                while (nextSeq[0] < messages)
                {
                    if (System.nanoTime() >= replayDeadline)
                    {
                        throw new IllegalStateException(
                            "timed out replaying messages: got=" + nextSeq[0] + " expected=" + messages);
                    }
                    if (replaySub.poll(asm, 16) == 0)
                    {
                        Thread.sleep(1);
                    }
                }
            }
            writeMarker(doneFile);
        }
    }

    private static void runClusterServer(final String[] args) throws Exception
    {
        final String aeronDir = args[1];
        final Path clusterDir = Paths.get(args[2]);
        final Path archiveDir = Paths.get(args[3]);
        final int p0 = Integer.parseInt(args[4]);
        final int p1 = Integer.parseInt(args[5]);
        final int p2 = Integer.parseInt(args[6]);
        final int p3 = Integer.parseInt(args[7]);
        final int p4 = Integer.parseInt(args[8]);
        final int p5 = Integer.parseInt(args[9]);
        final Path readyFile = Paths.get(args[10]);
        final Path stopFile = Paths.get(args[11]);

        final String clusterMembers =
            "0,127.0.0.1:" + p0 +
            ",127.0.0.1:" + p1 +
            ",127.0.0.1:" + p2 +
            ",127.0.0.1:" + p3 +
            ",127.0.0.1:" + p4;

        final MediaDriver.Context driverCtx = new MediaDriver.Context()
            .aeronDirectoryName(aeronDir)
            .threadingMode(ThreadingMode.SHARED)
            .ipcTermBufferLength(64 * 1024)
            .publicationTermBufferLength(64 * 1024)
            .dirDeleteOnStart(true)
            .dirDeleteOnShutdown(true);

        final Archive.Context archiveCtx = new Archive.Context()
            .aeronDirectoryName(aeronDir)
            .archiveDir(archiveDir.toFile())
            .threadingMode(ArchiveThreadingMode.SHARED)
            .segmentFileLength(128 * 1024)
            .controlChannel("aeron:udp?endpoint=127.0.0.1:" + p4)
            .controlChannelEnabled(true)
            .localControlChannel("aeron:ipc")
            .replicationChannel("aeron:udp?endpoint=127.0.0.1:" + p5)
            .recordingEventsEnabled(false)
            .authorisationServiceSupplier(() -> AuthorisationService.ALLOW_ALL)
            .deleteArchiveOnStart(true);

        final AeronArchive.Context cmArchiveCtx = new AeronArchive.Context()
            .aeronDirectoryName(aeronDir)
            .controlRequestChannel("aeron:ipc")
            .controlResponseChannel("aeron:ipc");

        final ConsensusModule.Context consensusCtx = new ConsensusModule.Context()
            .aeronDirectoryName(aeronDir)
            .clusterDir(clusterDir.toFile())
            .clusterMemberId(0)
            .appointedLeaderId(0)
            .clusterMembers(clusterMembers)
            .ingressChannel("aeron:udp")
            .logChannel("aeron:udp?control-mode=manual")
            .replicationChannel("aeron:udp?endpoint=127.0.0.1:" + p5)
            .archiveContext(cmArchiveCtx.clone())
            .authorisationServiceSupplier(() -> AuthorisationService.ALLOW_ALL)
            .deleteDirOnStart(true);

        final AtomicBoolean isLeader = new AtomicBoolean(false);
        final ClusteredService echoService = new ClusteredService()
        {
            private Cluster cluster;
            private final UnsafeBuffer txBuf = new UnsafeBuffer(BufferUtil.allocateDirectAligned(1024, 8));

            @Override
            public void onStart(final Cluster cluster, final Image snapshotImage)
            {
                this.cluster = cluster;
            }

            @Override
            public void onSessionOpen(final ClientSession session, final long timestamp)
            {
            }

            @Override
            public void onSessionClose(final ClientSession session, final long timestamp, final CloseReason closeReason)
            {
            }

            @Override
            public void onSessionMessage(
                final ClientSession session,
                final long timestamp,
                final DirectBuffer buffer,
                final int offset,
                final int length,
                final Header header)
            {
                final String req = buffer.getStringWithoutLengthUtf8(offset, length);
                final byte[] out = ("echo:" + req).getBytes(StandardCharsets.UTF_8);
                txBuf.putBytes(0, out);
                for (int attempt = 0; attempt < 200; attempt++)
                {
                    if (session.offer(txBuf, 0, out.length) > 0)
                    {
                        return;
                    }
                    cluster.idleStrategy().idle();
                }
                throw new IllegalStateException("failed to offer cluster echo response");
            }

            @Override
            public void onTimerEvent(final long correlationId, final long timestamp)
            {
            }

            @Override
            public void onTakeSnapshot(final ExclusivePublication snapshotPublication)
            {
            }

            @Override
            public void onRoleChange(final Cluster.Role newRole)
            {
                isLeader.set(newRole == Cluster.Role.LEADER);
            }

            @Override
            public void onTerminate(final Cluster cluster)
            {
            }
        };

        final ClusteredServiceContainer.Context serviceCtx = new ClusteredServiceContainer.Context()
            .aeronDirectoryName(aeronDir)
            .clusterDir(clusterDir.toFile())
            .serviceId(0)
            .archiveContext(cmArchiveCtx.clone())
            .clusteredService(echoService);

        try (ClusteredMediaDriver ignored = ClusteredMediaDriver.launch(driverCtx, archiveCtx, consensusCtx);
             ClusteredServiceContainer ignoredSvc = ClusteredServiceContainer.launch(serviceCtx))
        {
            final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(25);
            while (!isLeader.get())
            {
                if (System.nanoTime() >= deadline)
                {
                    throw new IllegalStateException("timed out waiting for Java cluster leader");
                }
                Thread.sleep(10);
            }
            writeMarker(readyFile);
            while (!Files.exists(stopFile))
            {
                Thread.sleep(20);
            }
        }
    }

    private static void runClusterClient(final String[] args) throws Exception
    {
        final String aeronDir = args[1];
        final String ingressEndpoints = args[2];
        final String egressChannel = args[3];
        final int messages = Integer.parseInt(args[4]);
        final Path doneFile = Paths.get(args[5]);

        final List<String> replies = new ArrayList<>();
        final EgressListener listener = (clusterSessionId, timestamp, buffer, offset, length, header) ->
            replies.add(buffer.getStringWithoutLengthUtf8(offset, length));

        final AeronCluster.Context ctx = new AeronCluster.Context()
            .aeronDirectoryName(aeronDir)
            .ingressChannel("aeron:udp")
            .ingressEndpoints(ingressEndpoints)
            .egressChannel(egressChannel)
            .egressListener(listener)
            .messageTimeoutNs(TimeUnit.SECONDS.toNanos(15));

        try (AeronCluster cluster = AeronCluster.connect(ctx))
        {
            final UnsafeBuffer txBuf = new UnsafeBuffer(BufferUtil.allocateDirectAligned(256, 8));
            final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
            long nextKeepAliveNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(250);

            for (int i = 0; i < messages; i++)
            {
                final String msg = "ping-" + i;
                final byte[] bytes = msg.getBytes(StandardCharsets.UTF_8);
                txBuf.putBytes(0, bytes);
                while (cluster.offer(txBuf, 0, bytes.length) < 0)
                {
                    if (System.nanoTime() >= deadline)
                    {
                        throw new IllegalStateException("timed out offering cluster msg=" + msg);
                    }
                    cluster.pollEgress();
                    Thread.yield();
                }

                final String expected = "echo:" + msg;
                while (replies.size() <= i)
                {
                    if (System.nanoTime() >= deadline)
                    {
                        throw new IllegalStateException("timed out waiting for cluster reply " + expected);
                    }
                    cluster.pollEgress();
                    if (System.nanoTime() >= nextKeepAliveNs)
                    {
                        cluster.sendKeepAlive();
                        nextKeepAliveNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(250);
                    }
                    Thread.sleep(1);
                }
                if (!expected.equals(replies.get(i)))
                {
                    throw new IllegalStateException(
                        "reply mismatch at " + i + ": expected=" + expected + " actual=" + replies.get(i));
                }
            }
            writeMarker(doneFile);
        }
    }
}
