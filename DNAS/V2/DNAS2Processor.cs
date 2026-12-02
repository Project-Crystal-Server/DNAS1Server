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

using Crystal.DNASServer.DNAS.V2.Receive;
using Crystal.DNASServer.DNAS.V2.Send;

namespace Crystal.DNASServer.DNAS.V2
{
    // Handles DNAS v2.1 - v2.80. Reimplementation of DnasRep.
    public class DNAS2Processor()
    {
        private const int TOKEN_SIZE = 0x20;

        public bool Process(string gateway, byte[] requestPacket, out byte[]? responsePacket)
        {
            // Verify packet sizes and get the header
            responsePacket = null;
            if (requestPacket.Length < PacketHeader.SIZE)
                return false;

            PacketHeader? header = PacketHeader.Parse(requestPacket);
            if (header == null || PacketHeader.SIZE + header.DataSize < requestPacket.Length)
                return false;

            // The connect reply's Security field holds a session token, which the client sends back in later
            // requests. Captures for those requests are named after these 8 bytes of it.
            byte[] sessionKey = header.Security[23..31];

            // Sent if there is no captured reply
            byte status = StatusResponse.SUCCESS;

            // Process packet
            byte[] data = requestPacket[PacketHeader.SIZE..];
            switch (header.Opcode & 0xFF)
            {
                case 0:
                    {
                        ConnectRequest? request = ConnectRequest.Read(data);
                        if (request == null)
                            return false;

                        Console.WriteLine($"DNAS2 connect request");
                        byte[]? capture = CaptureStore.Find(gateway, header, request.GameKey);
                        if (capture == null)
                            break;

                        // A one-byte capture is just a status
                        if (capture.Length == 1)
                        {
                            status = capture[0];
                            break;
                        }

                        // The whole payload is needed to make the encryption key
                        if (request.Payload.Length < ConnectRequest.PAYLOAD_SIZE)
                            return false;

                        // Connect captures are the session token followed by the body
                        byte[] token = capture[..TOKEN_SIZE];
                        byte[] responseData = new ConnectResponse(capture[TOKEN_SIZE..], request.Payload).GetBytes();
                        responsePacket = new PacketHeader(header.Flags, (ushort)((header.Opcode & 0xFF00) | ConnectResponse.OPCODE), token, (uint)responseData.Length).GetPacket(responseData);
                        return true;
                    }
                case 1:
                    {
                        AuthenticateRequest? request = AuthenticateRequest.Read(data);
                        Console.WriteLine($"DNAS2 authenticate request");
                        byte[]? capture = CaptureStore.Find(gateway, header, sessionKey);
                        if (capture == null)
                            break;

                        byte[] responseData = new AuthenticateResponse(capture).GetBytes();
                        responsePacket = new PacketHeader(header.Flags, (ushort)((header.Opcode & 0xFF00) | AuthenticateResponse.OPCODE), header.Security, (uint)responseData.Length).GetPacket(responseData);
                        return true;
                    }
                case 3:
                    {
                        Console.WriteLine($"DNAS2 download request");
                        byte[]? capture = CaptureStore.Find(gateway, header, sessionKey);
                        if (capture == null)
                            break;

                        byte[] responseData = new DownloadResponse(capture).GetBytes();
                        responsePacket = new PacketHeader(header.Flags, (ushort)((header.Opcode & 0xFF00) | DownloadResponse.OPCODE), header.Security, (uint)responseData.Length).GetPacket(responseData);
                        return true;
                    }
                case 8:
                    {
                        Console.WriteLine($"DNAS2 unique ID request");
                        byte[]? capture = CaptureStore.Find(gateway, header, sessionKey);
                        if (capture == null)
                            break;

                        byte[] responseData = new UniqueIdResponse(capture).GetBytes();
                        responsePacket = new PacketHeader(header.Flags, (ushort)((header.Opcode & 0xFF00) | UniqueIdResponse.OPCODE), header.Security, (uint)responseData.Length).GetPacket(responseData);
                        return true;
                    }
                default:
                    return false;
            }

            // No captured reply, or the capture is just a status
            Console.WriteLine($"DNAS2 sending status 0x{status:X2}");
            byte[] statusData = new StatusResponse(status).GetBytes();
            responsePacket = new PacketHeader(header.Flags, StatusResponse.OPCODE, new byte[TOKEN_SIZE], (uint)statusData.Length).GetPacket(statusData);
            return true;
        }
    }
}
