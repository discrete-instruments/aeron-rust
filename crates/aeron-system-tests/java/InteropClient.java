import io.aeron.Aeron;
import io.aeron.ExclusivePublication;
import io.aeron.FragmentAssembler;
import io.aeron.Subscription;
import io.aeron.driver.MediaDriver;
import io.aeron.driver.ThreadingMode;
import org.agrona.BufferUtil;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.UnsafeBuffer;

import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.concurrent.TimeUnit;

public final class InteropClient
{
    public static void main(final String[] args) throws Exception
    {
        if (args.length < 1)
        {
            throw new IllegalArgumentException("usage: InteropClient <driver|pub|sub> ...");
        }
        switch (args[0])
        {
            case "driver":
                runDriver(args);
                break;
            case "pub":
                runPub(args);
                break;
            case "sub":
                runSub(args);
                break;
            default:
                throw new IllegalArgumentException("unknown mode: " + args[0]);
        }
    }

    private static void writeMarker(final Path marker) throws Exception
    {
        final Path tmp = Paths.get(marker.toString() + ".tmp");
        Files.writeString(tmp, "ok\n");
        Files.move(tmp, marker, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    }

    private static void runDriver(final String[] args) throws Exception
    {
        final String aeronDir = args[1];
        final Path readyFile = Paths.get(args[2]);
        final Path stopFile = Paths.get(args[3]);
        final MediaDriver.Context ctx = new MediaDriver.Context()
            .aeronDirectoryName(aeronDir)
            .threadingMode(ThreadingMode.SHARED)
            .ipcTermBufferLength(64 * 1024)
            .publicationTermBufferLength(64 * 1024)
            .dirDeleteOnStart(true)
            .dirDeleteOnShutdown(true);

        try (MediaDriver ignored = MediaDriver.launch(ctx))
        {
            writeMarker(readyFile);
            while (!Files.exists(stopFile))
            {
                Thread.sleep(20);
            }
        }
    }

    private static void runPub(final String[] args) throws Exception
    {
        final String aeronDir = args[1];
        final String channel = args[2];
        final int streamId = Integer.parseInt(args[3]);
        final int messages = Integer.parseInt(args[4]);
        final int payloadSize = Integer.parseInt(args[5]);
        final long timeoutNs = TimeUnit.SECONDS.toNanos(Long.parseLong(args[6]));
        final Path doneFile = args.length > 7 ? Paths.get(args[7]) : null;

        final Aeron.Context ctx = new Aeron.Context().aeronDirectoryName(aeronDir);
        try (Aeron aeron = Aeron.connect(ctx);
             ExclusivePublication pub = aeron.addExclusivePublication(channel, streamId))
        {
            final long deadline = System.nanoTime() + timeoutNs;
            while (!pub.isConnected())
            {
                if (System.nanoTime() >= deadline)
                {
                    throw new IllegalStateException("timed out waiting for Java publication connection");
                }
                Thread.sleep(2);
            }

            final UnsafeBuffer buf = new UnsafeBuffer(BufferUtil.allocateDirectAligned(payloadSize, 8));
            for (int i = 8; i < payloadSize; i++)
            {
                buf.putByte(i, (byte) 0xA5);
            }

            for (long seq = 0; seq < messages; seq++)
            {
                buf.putLong(0, seq, ByteOrder.LITTLE_ENDIAN);
                while (pub.offer(buf, 0, payloadSize) < 0)
                {
                    if (System.nanoTime() >= deadline)
                    {
                        throw new IllegalStateException("timed out offering seq=" + seq);
                    }
                    Thread.onSpinWait();
                }
            }

            if (doneFile != null)
            {
                while (!Files.exists(doneFile))
                {
                    if (System.nanoTime() >= deadline)
                    {
                        throw new IllegalStateException("timed out waiting for subscriber done marker");
                    }
                    Thread.sleep(5);
                }
            }
            else
            {
                Thread.sleep(200);
            }
        }
    }

    private static void runSub(final String[] args) throws Exception
    {
        final String aeronDir = args[1];
        final String channel = args[2];
        final int streamId = Integer.parseInt(args[3]);
        final int messages = Integer.parseInt(args[4]);
        final int payloadSize = Integer.parseInt(args[5]);
        final long timeoutNs = TimeUnit.SECONDS.toNanos(Long.parseLong(args[6]));
        final Path readyFile = Paths.get(args[7]);
        final Path doneFile = Paths.get(args[8]);

        final Aeron.Context ctx = new Aeron.Context().aeronDirectoryName(aeronDir);
        try (Aeron aeron = Aeron.connect(ctx);
             Subscription sub = aeron.addSubscription(channel, streamId))
        {
            writeMarker(readyFile);
            final long[] nextSeq = {0L};
            final FragmentAssembler assembler = new FragmentAssembler(
                (final DirectBuffer buffer, final int offset, final int length, final io.aeron.logbuffer.Header header) ->
                {
                    if (length != payloadSize)
                    {
                        throw new IllegalStateException(
                            "length mismatch at seq=" + nextSeq[0] + ": expected=" + payloadSize + " actual=" + length);
                    }
                    final long seq = buffer.getLong(offset, ByteOrder.LITTLE_ENDIAN);
                    if (seq != nextSeq[0])
                    {
                        throw new IllegalStateException(
                            "seq mismatch: expected=" + nextSeq[0] + " actual=" + seq);
                    }
                    for (int i = 8; i < length; i++)
                    {
                        final byte b = buffer.getByte(offset + i);
                        if (b != (byte) 0xA5)
                        {
                            throw new IllegalStateException(
                                "payload mismatch at seq=" + seq + " byte=" + i + " val=" + b);
                        }
                    }
                    nextSeq[0]++;
                });

            final long deadline = System.nanoTime() + timeoutNs;
            while (nextSeq[0] < messages)
            {
                if (System.nanoTime() >= deadline)
                {
                    throw new IllegalStateException(
                        "timed out receiving messages: got=" + nextSeq[0] + " expected=" + messages);
                }
                if (sub.poll(assembler, 16) == 0)
                {
                    Thread.sleep(1);
                }
            }
            writeMarker(doneFile);
        }
    }
}
