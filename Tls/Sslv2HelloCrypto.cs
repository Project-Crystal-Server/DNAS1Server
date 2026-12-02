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
    using Org.BouncyCastle.Tls.Crypto;

    // Both sides check a hash of all the handshake messages at the end of the handshake. The client hashes the
    // SSLv2-style hello it sent, but BouncyCastle only sees the converted one, so the hashes swap it back.
    // A new instance is needed for every connection.
    public class Sslv2HelloCrypto : LegacyTlsCrypto
    {
        private readonly Sslv2Hello Hello;

        public Sslv2HelloCrypto(Sslv2Hello hello)
        {
            Hello = hello;
        }

        public override TlsHash CreateHash(int cryptoHashAlgorithm)
        {
            return new HelloHash(base.CreateHash(cryptoHashAlgorithm), Hello, false);
        }

        // BouncyCastle buffers the handshake messages and hashes them together, so the first update of a
        // handshake hash always starts with the whole converted hello. The hello has the client's random
        // in it, so no other data will match.
        private class HelloHash : TlsHash
        {
            private readonly TlsHash Hash;
            private readonly Sslv2Hello Hello;
            private bool Started;

            public HelloHash(TlsHash hash, Sslv2Hello hello, bool started)
            {
                Hash = hash;
                Hello = hello;
                Started = started;
            }

            public void Update(byte[] input, int inOff, int len)
            {
                Update(input.AsSpan(inOff, len));
            }

            public void Update(ReadOnlySpan<byte> input)
            {
                if (input.IsEmpty)
                    return;

                if (!Started && input.StartsWith(Hello.Converted))
                {
                    Hash.Update(Hello.Original);
                    input = input[Hello.Converted.Length..];
                }

                Started = true;
                Hash.Update(input);
            }

            // Calculating the hash also resets it
            public byte[] CalculateHash()
            {
                Started = false;
                return Hash.CalculateHash();
            }

            public TlsHash CloneHash()
            {
                return new HelloHash(Hash.CloneHash(), Hello, Started);
            }

            public void Reset()
            {
                Started = false;
                Hash.Reset();
            }
        }
    }
}
