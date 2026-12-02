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

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Crystal.DNASServer.DNAS.V2.Send
{
    // The encryption steps and fixed key are covered by the MIT licence in Data/Captures/LICENSE.txt.
    public class ConnectResponse
    {
        public readonly byte[] Data;
        public readonly byte[] RequestPayload;

        public const int OPCODE = 0x5;

        private static readonly byte[] FixedKey = Convert.FromHexString("eb711416cb0ab016ae190174b5ce63397b01b91880145e34");
        private static readonly byte[] FixedIv = Convert.FromHexString("c510a6400a9b022f");

        public ConnectResponse(byte[] data, byte[] requestPayload)
        {
            Data = data;
            RequestPayload = requestPayload;
        }

        public byte[] GetBytes()
        {
            byte[] result = (byte[])Data.Clone();

            // Encrypt the inner block with a key and IV made from the request
            byte[] keyData = [.. Hash(RequestPayload, 0x14), .. Hash(RequestPayload, 0)[..12]];
            Encrypt(result, 0xA0, 0x20, keyData[..24], keyData[24..]);

            // Then encrypt the body with the fixed key. An HDD reply's extra last byte is left as it is.
            Encrypt(result, 0, 0x120, FixedKey, FixedIv);

            return result;
        }

        private static byte[] Hash(byte[] data, int offset)
        {
            Sha1Digest sha1 = new();
            byte[] result = new byte[sha1.GetDigestSize()];
            sha1.BlockUpdate(data, offset, data.Length - offset);
            sha1.DoFinal(result, 0);
            return result;
        }

        // 3DES in CBC mode, without padding
        private static void Encrypt(byte[] data, int offset, int length, byte[] key, byte[] iv)
        {
            CbcBlockCipher cipher = new(new DesEdeEngine());
            cipher.Init(true, new ParametersWithIV(new KeyParameter(key), iv));
            for (int i = offset; i < offset + length; i += cipher.GetBlockSize())
                cipher.ProcessBlock(data, i, data, i);
        }
    }
}
