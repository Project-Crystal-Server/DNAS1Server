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

namespace Crystal.DNASServer.DNAS.V2
{
    // Finds captured server replies in captures/<gateway>/ next to the executable.
    // Files are named <key>_<first 4 bytes of the request>, in lowercase hex. They hold the reply body without
    // its header. Connect replies have their session token first, or are just a one-byte status.
    // Folder and file names must match exactly on Linux, where file names are case-sensitive.
    public static class CaptureStore
    {
        // The second byte of a packet is the operation
        private const byte OPERATION_UNIQUE_ID = 0x08;
        private const byte OPERATION_INSTALL = 0x10;
        private const byte OPERATION_NORMAL = 0x18;

        private static readonly string Root = Path.Combine(AppContext.BaseDirectory, "captures");

        // The gateway comes from the request path, so only these folders can be read.
        private static readonly string[] Gateways = { "us-gw", "eu-gw", "gai-gw" };

        public static byte[]? Find(string gateway, PacketHeader request, byte[] key)
        {
            if (!Gateways.Contains(gateway))
                return null;

            byte operation = (byte)(request.Flags >> 8);
            byte[]? capture = Read(gateway, request, key, operation);

            // An install reply is a normal or unique ID reply with a different operation byte.
            if (capture == null && operation == OPERATION_INSTALL)
                capture = Read(gateway, request, key, OPERATION_NORMAL) ?? Read(gateway, request, key, OPERATION_UNIQUE_ID);

            return capture;
        }

        private static byte[]? Read(string gateway, PacketHeader request, byte[] key, byte operation)
        {
            string name = $"{Convert.ToHexStringLower(key)}_{request.Flags & 0xFF:x2}{operation:x2}{request.Opcode:x4}";
            string file = Path.Combine(Root, gateway, name);
            return File.Exists(file) ? File.ReadAllBytes(file) : null;
        }
    }
}
