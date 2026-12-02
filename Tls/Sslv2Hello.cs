/*
===========================================================================
Copyright (C) 2019-2026 Project Crystal Dev Team

This file is part of Project Crystal Server.

Project Crystal Server is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

Project Crystal Server is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with Project Crystal Server. If not, see <https://www.gnu.org/licenses/>.
===========================================================================

Special thanks to Luke Usher (Insignia) for research help.
Special thanks to l_oliveira for PS2 technical advice.
Special thanks to Pancakes (Dricaster) for key/certificate.

===========================================================================
*/

namespace Crystal.DNASServer.Tls
{
    using System;
    using System.IO;
    using System.Net.Sockets;

    // DNAS v2.5 clients start with a ClientHello in the old SSLv2 format, even though it asks for TLS 1.0.
    // BouncyCastle doesn't accept that format, so this converts it to a normal one (RFC 2246, appendix E).
    public class Sslv2Hello
    {
        public readonly byte[] Original;    // Without its 2-byte record header, which is how the client hashes it
        public readonly byte[] Converted;   // The same hello as a normal handshake message
        public readonly byte[] Record;      // The converted hello in a TLS record

        private const int HeaderSize = 9;
        private const int MaxSize = 4096;
        private const int MinChallengeSize = 16;
        private const int RandomSize = 32;

        // Returns null, without reading anything, if the client isn't sending an SSLv2-style hello.
        public static Sslv2Hello? Read(Socket socket, Stream stream)
        {
            // The first byte of a TLS record is its type, which never has the top bit set.
            byte[] first = new byte[1];
            if (socket.Receive(first, SocketFlags.Peek) == 0 || (first[0] & 0x80) == 0)
                return null;

            byte[] recordHeader = new byte[2];
            stream.ReadExactly(recordHeader);
            int size = ((recordHeader[0] & 0x7F) << 8) | recordHeader[1];
            if (size > MaxSize)
                throw new InvalidDataException($"SSLv2-style hello is too big ({size} bytes)");

            byte[] original = new byte[size];
            stream.ReadExactly(original);
            return new Sslv2Hello(original);
        }

        public Sslv2Hello(byte[] original)
        {
            // Message type (1), version (2), then the sizes of the cipher specs, session ID and challenge (2 each)
            if (original.Length < HeaderSize || original[0] != 1 || original[1] != 3)
                throw new InvalidDataException("Not an SSLv2-style hello for SSL 3.0 or TLS");

            int cipherSpecsSize = (original[3] << 8) | original[4];
            int sessionIdSize = (original[5] << 8) | original[6];
            int challengeSize = (original[7] << 8) | original[8];
            if (cipherSpecsSize % 3 != 0 || challengeSize < MinChallengeSize ||
                HeaderSize + cipherSpecsSize + sessionIdSize + challengeSize != original.Length)
                throw new InvalidDataException("Malformed SSLv2-style hello");

            // Cipher specs are 3 bytes. The ones starting with 0 are normal cipher suites, the rest are SSLv2 only.
            using MemoryStream cipherSuites = new();
            for (int i = HeaderSize; i < HeaderSize + cipherSpecsSize; i += 3)
            {
                if (original[i] == 0)
                    cipherSuites.Write(original, i + 1, 2);
            }

            // The challenge comes last. It becomes the client random, with zeros in front if it is too short.
            byte[] random = new byte[RandomSize];
            int randomUsed = Math.Min(challengeSize, RandomSize);
            Array.Copy(original, original.Length - randomUsed, random, RandomSize - randomUsed, randomUsed);

            // Version, random, no session ID, cipher suites, no compression
            byte[] suites = cipherSuites.ToArray();
            byte[] body = [original[1], original[2], .. random, 0, (byte)(suites.Length >> 8), (byte)suites.Length, .. suites, 1, 0];

            Original = original;
            Converted = [1, 0, (byte)(body.Length >> 8), (byte)body.Length, .. body];
            Record = [22, 3, Math.Min(original[2], (byte)1), (byte)(Converted.Length >> 8), (byte)Converted.Length, .. Converted];
        }
    }
}
