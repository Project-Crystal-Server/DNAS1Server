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

namespace Crystal.DNASServer.DNAS.V2.Receive
{
    public class ConnectRequest
    {
        public readonly uint Version;       // 0x00020005 is v2.5
        public readonly byte[] GameKey;
        public readonly byte[] Payload;     // Looks encrypted; only used to make the reply's encryption key

        public const int GAME_KEY_SIZE = 0x8;
        public const int PAYLOAD_SIZE = 0x100;

        public static ConnectRequest? Read(byte[] data)
        {
            try
            {
                return new ConnectRequest(data);
            }
            catch (Exception)
            {
                return null;
            }
        }

        private ConnectRequest(byte[] data)
        {
            using MemoryStream mstream = new(data);
            using BinaryReader reader = new(mstream);

            Version = Utils.SwapEndian(reader.ReadUInt32());
            GameKey = reader.ReadBytes(GAME_KEY_SIZE);
            if (GameKey.Length < GAME_KEY_SIZE)
                throw new EndOfStreamException();
            Payload = reader.ReadBytes(PAYLOAD_SIZE);
        }
    }
}
