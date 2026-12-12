// 1. Catch synchronous errors
process.on('uncaughtException', (err) => {
    console.error(`[${new Date().toLocaleString()}] UNCAUGHT EXCEPTION:`, err.stack || err);
    // Short delay to ensure logs are flushed to disk
    setTimeout(() => process.exit(1), 100);
});

// 2. Catch asynchronous promise failures (Database errors, etc.)
process.on('unhandledRejection', (reason, promise) => {
    console.error(`[${new Date().toLocaleString()}] UNHANDLED REJECTION at:`, promise, 'reason:', reason);
});

const fs = require("fs");
const path = require("path");
const http = require("http");
const https = require("https");
const WebSocket = require("ws");

/**
 * This file used to be two files: mainServer.js for the local Docker stack and
 * mainServer.https.js for production. They drifted, and because production ran
 * the HTTPS copy, fixes applied only to the other one never actually shipped.
 * One file now serves both; the only thing that varies is how the server is
 * created.
 *
 * The two deployments also lay the shared modules out differently -- Docker
 * mounts them beside this file, production keeps them one directory up -- so
 * resolve that instead of hard-coding either.
 */
const SHARED_DIR = fs.existsSync(path.join(__dirname, "shared"))
  ? path.join(__dirname, "shared")
  : path.join(__dirname, "..", "shared");

const db = require(path.join(SHARED_DIR, "db"));
const { authorizeRoomJoin, capUntilAdmitted, isCurrentAdmission, roomKey } = require(path.join(SHARED_DIR, "roomAdmission"));
const { checkHostSecretCode } = require(path.join(SHARED_DIR, "authHost"));
const { verifyGuestToken, verifyOpenGuestToken, isPlayerAllowedForActivity } = require(
  path.join(SHARED_DIR, "authGuest"),
);

const CERT_DIR =
  process.env.WS_CERT_DIR ||
  "/etc/letsencrypt/live/ws.presentationassistants.com";

/**
 * TLS is used when certificates are present, which is how production runs.
 * WS_TLS=1 demands them, WS_TLS=0 forces plaintext for local work, and left
 * unset their presence decides.
 *
 * What this deliberately will not do is fall back to plaintext when the
 * certificates exist but cannot be read. That would turn a permissions mistake
 * into a server that looks healthy while quietly serving ws://, so -- as the
 * old HTTPS copy did -- it exits instead.
 */
function createServer() {
  const wantTls =
    process.env.WS_TLS === "1"
      ? true
      : process.env.WS_TLS === "0"
        ? false
        : fs.existsSync(path.join(CERT_DIR, "cert.pem"));

  if (!wantTls) {
    console.log(
      `[${new Date().toLocaleString()}] No certificates configured; listening without TLS.`,
    );
    return { server: http.createServer(), scheme: "ws" };
  }

  try {
    const server = https.createServer({
      cert: fs.readFileSync(path.join(CERT_DIR, "cert.pem")),
      key: fs.readFileSync(path.join(CERT_DIR, "privkey.pem")),
      ca: fs.readFileSync(path.join(CERT_DIR, "chain.pem")),
    });
    console.log(
      `[${new Date().toLocaleString()}] SSL Certificates loaded successfully.`,
    );
    return { server, scheme: "wss" };
  } catch (err) {
    console.error(
      `[${new Date().toLocaleString()}] CRITICAL ERROR: Failed to load SSL certificates from ${CERT_DIR}.`,
    );
    console.error(
      `Check permissions for /etc/letsencrypt/. You may need to run: sudo chmod -R 755 /etc/letsencrypt/`,
    );
    console.error(err.message);
    process.exit(1);
  }
}

const { server, scheme } = createServer();

// Create a WebSocket server attached to the HTTP server
// A host's full state carries every page's images as base64, so an admitted
// socket keeps the 100 MiB ws has always allowed here. A socket that has not
// joined yet gets far less: capUntilAdmitted.
const MAX_PAYLOAD_BYTES = 100 * 1024 * 1024;
const wss = new WebSocket.Server({ server, maxPayload: MAX_PAYLOAD_BYTES });

const rooms = Object.create(null);  // Store rooms and their associated WebSocket clients
const clientRoom = new Map(); // Map WebSocket => roomId

// Count viewers from the room itself, so unmatched add/subtract messages can't drift the total.
function sendViewCount(room) {
    const host = rooms[room].host;
    if (!host || host.readyState !== WebSocket.OPEN) return;
    // A guest with two tabs, or a stale socket after a network switch, still counts once.
    const viewers = new Set();
    rooms[room].guests.forEach(guest => { if (guest.viewing) viewers.add(guest.guestId); });
    host.send(JSON.stringify({ type: "updateViewCount", value: viewers.size }));
}

const interval = setInterval(() => {
    wss.clients.forEach(ws => {
        if (ws.isAlive === false) return ws.terminate();

        ws.isAlive = false;
        ws.ping(() => {}); // Sends a ping
    });
}, 30000); // Every 30 seconds

const canvasMessageTypes = new Set([
    "draw",
    "shape",
    "line",
    "table",
    "updateProperty",
    "updatePropertyBulk",
    "layerChange",
    "icon",
    "image",
    "erase",
    "clear",
    "text",
    "pageChange",
    "laser",
    "editObjects",
    "delete",
    "deleteBulk",
    "undo",
    "redo",
    "timeline",
    "timelineEventAdd",
    "timelineEventMove",
    "timelineEventUpdate",
    "timelineEventRemove",
    "timelineTrackUpdate",
    "timelineUpdate",
    "syncGuestViewCount",
]);

wss.on("close", () => {
    clearInterval(interval);
});

// handle WebSocket connections
wss.on('connection', async (ws, req) => {
    capUntilAdmitted(ws);
    ws.isAlive = true;

    ws.on("pong", () => {
        ws.isAlive = true;
    });

    ws.on('message', async (msg) => {
    let data;
    try {
        data = JSON.parse(msg);
    } catch (e) {
        console.warn(`Received invalid JSON message (${msg.length} bytes)`);
        return; // ignore invalid message
    }

    if (data.type === "join") {
      const admission = await authorizeRoomJoin(ws, data, data.room, 'drawingBoard');
      if (!admission || !isCurrentAdmission(ws, admission.attempt)) return;
        // Keyed by the admitted room rather than the code the client sent.
        const room = roomKey(admission.room);
        const role = data.role; // "host" or "guest"
        if (typeof room !== "string" || room.trim() === "") {
            console.warn("Join rejected: invalid room", room);

            ws.send(JSON.stringify({
                type: "error",
                reason: "Invalid room"
            }));

            ws.close(1008, "Invalid room"); // Policy Violation
            return;
        }

        if (role !== "host" && role !== "guest") {
            ws.close(1008, "Invalid role");
            return;
        }

        console.log(`[${new Date().toLocaleString()}] Client joined room ${room} with role: ${data.role}`);
        // Save role on the WebSocket instance as well.
        ws.role = role;
        // If this room doesn’t already exist: Create a new room entry.
        // Initialize it with an empty list of questions, and a set of connected clients.
        if (!rooms[room]) {
            rooms[room] = { guests: new Set(), host: null };
        }
        if (role === "host") {
	    const hostId = data.hostId;
	    const hostSecret = data.secretCode;
	    // host logic
	    console.log(`[${new Date().toLocaleString()}] Host ${hostId} attempting to connect`);
            const isValid = true;
            // no need to proceed if this is the host but has an invalid secret code.
            if (!isValid) {
		// Already handled in checkHostSecretCode: error sent and ws.close() called
                return;
            }
            if (rooms[room].host) {
                // Already a host exists, let the new one take over.
                // Notify old host they're being replaced
                if (rooms[room].host.readyState === WebSocket.OPEN) {
                    rooms[room].host.send(JSON.stringify({
                        type: "info",
                        message: "You have been disconnected because a new host joined."
                    }));
                    rooms[room].host.close();
                }
            }

            // Assign new host
            rooms[room].host = ws;
	    ws.hostId = data.hostId;
	    console.log(`[${new Date().toLocaleString()}] Host ${ws.hostId} connected to room: ${room}`);
            // When host joins/rejoins, sync all guests with the host's current state
            // No need to clear guests first - fullBroadcast will replace their entire pages array
            // This prevents guests from seeing a blank canvas during the sync
            if (rooms[room].guests.size > 0) {
                console.log(`[${new Date().toLocaleString()}] Host joined room ${data.room}, requesting full state broadcast to ${rooms[room].guests.size} guests`);
                ws.send(JSON.stringify({ type: "requestFullBroadcast" }));
            }


            sendViewCount(room);

        } else if (role === "guest") {
	    const mode = data.mode;
            const token = data.guestToken;
            if (!token) {
                ws.send(JSON.stringify({ type: "error", message: "No guest token provided" }));
                ws.close();
                return;
            }
	    let guestInfo = null;
	    if (mode === "group") {
                guestInfo = admission.guestInfo;   // existing audience logic
            } else if (mode === "open") {
                guestInfo = admission.guestInfo; // open room logic
            }
            if (!guestInfo) {
                ws.send(JSON.stringify({ type: "error", message: "Invalid guest token" }));
                ws.close();
                return;
            }

            ws.guestId = guestInfo.guestId;
            ws.groupId = guestInfo.groupId;

	    ws.allowed = false;
	    // For now, we only support editing permission for group mode.
	    if(mode === "group") {
	        try {
		    ws.allowed = admission.allowed;
		    console.log(`[${new Date().toLocaleString()}] Guest ${ws.guestId} drawingBoard edit permission: ${ws.allowed}`);
                } catch (err) {
		    console.error(`[${new Date().toLocaleString()}] Error verifying guest permissions:`, err);
                }
	    }
            console.log(`[${new Date().toLocaleString()}] Guest ${ws.guestId} connected to room: ${room}`);
            // Add the current guest client’s WebSocket (ws) to the set of guests for that room.
            // A guest that reconnects after leaving the board isn't viewing. Guest pages
            // loaded before this field existed send none, and they join from the board.
            ws.viewing = data.viewing !== false;
            rooms[room].guests.add(ws);
            sendViewCount(room);

	    // ---- Send a request of full state which asks the host to send full state to this guest ----
            const host = rooms[room].host;
           if (host && host.readyState === WebSocket.OPEN) {
            host.send(JSON.stringify({
                   type: "requestFullState",
		            targetGuestId: ws.guestId
               }));
           }
	}
        // Keep track of which room this WebSocket belongs to.
        clientRoom.set(ws, room);

    }if (data.type=="updateViewCount"){
        // Guests send the public room code with this, but only the room this
        // socket was admitted to counts.
        const room = clientRoom.get(ws);
        if (ws.role !== "guest" || !rooms[room]) return;
        ws.viewing = data.subtype == "add";
        sendViewCount(room);

    }else if(data.type=="enableDrawing"){
        const room = clientRoom.get(ws);
	if (ws.role !== "host" || !rooms[room]) {
            console.warn(`[${new Date().toLocaleString()}] enableDrawing rejected: Invalid role (${ws.role}) or room (${room})`);
            return;
        }
	let targetFound = false;
        rooms[room].guests.forEach((guest) => {
            if (guest.guestId == data.guestId) {
                targetFound = true;
                guest.allowed = true; // Ensure server-side permission flag is also updated
                guest.send(JSON.stringify({ type: "enableDrawing", guestId: data.guestId }));
                console.log(`[${new Date().toLocaleString()}] Host ${ws.hostId} enabled drawing for guest ID: ${data.guestId} in room: ${room}`);
            }
        });

        if (!targetFound) {
            console.warn(`[${new Date().toLocaleString()}] enableDrawing warning: Guest ID ${data.guestId} not found among active guests in room: ${room}`);
        }
    }else if(data.type=="disableDrawing"){
        const room = clientRoom.get(ws);
	if (ws.role !== "host" || !rooms[room]) {
            console.warn(`[${new Date().toLocaleString()}] disableDrawing rejected: Invalid role (${ws.role}) or room (${room})`);
            return;
        }
	rooms[room].guests.forEach((guest) => {
            guest.allowed = false; // Revoke server-side permission flag
            guest.send(JSON.stringify({ type: "disableDrawing" }));
        });

        console.log(`[${new Date().toLocaleString()}] Host ${ws.hostId} disabled drawing for guests in room: ${room}`);
    // } else if (data.type === "draw" || data.type === "shape" || data.type === "update-shape" || data.type === "delete-shape" || data.type === "icon" || data.type === "image" || data.type === "erase" || data.type === "clear" || data.type === "text" || data.type === "update-text" || data.type === "delete-text" || data.type === "pageChange" || data.type === "laser") {
    // use a set so as to avoid the above long chain of ||.
    } else if (data.type === "animationState") {
        // Animation playback belongs to the current presenter, including when a
        // guest has permission to draw ordinary objects on the board.
        const room = clientRoom.get(ws);
        const roomData = rooms[room];
        if (!roomData || ws !== roomData.host) return;
        if (!Number.isInteger(data.page) || data.page < 0 || data.page > 1000) return;
        if (data.animation !== null) {
            const animation = data.animation;
            if (!animation || typeof animation !== "object" ||
                !animation.sequence || !Array.isArray(animation.sequence.objects) ||
                animation.sequence.objects.length > 100 ||
                !Number.isInteger(animation.step) || animation.step < 0 || animation.step > 100 ||
                JSON.stringify(animation).length > 500000) return;
        }
        const update = JSON.stringify({
            type: "animationState",
            page: data.page,
            animation: data.animation,
            animate: data.animate === true
        });
        roomData.guests.forEach(guest => {
            if (guest.readyState === WebSocket.OPEN) guest.send(update);
        });
    }else if (canvasMessageTypes.has(data.type)) {
	// Look up the room this ws is part of
        const room = clientRoom.get(ws);

	if(ws.role === "host"){
	    console.log(`[${new Date().toLocaleString()}] Host ${ws.hostId} updated canvas in room: ${room}`);
	    // broadcast the update to all guest clients in the room
	    rooms[room].guests.forEach((guest) => {
		if (guest.readyState === WebSocket.OPEN) {
			guest.send(JSON.stringify(data)); // for sending to guests
		}
            });
	} else if(ws.role === "guest"){
	    if (!ws.allowed) {
                console.log(`[${new Date().toLocaleString()}] Guest ${ws.guestId} attempted to draw but is not allowed.`);
                return; // Ignore unauthorized drawing attempts
            }
            console.log(`[${new Date().toLocaleString()}] Guest ${ws.guestId} updated canvas in room: ${room}`);
            // send the update to the host, as long as this message is not coming from the host.
	    const host = rooms[room] ? rooms[room].host : null;
	    if (host && host.readyState === WebSocket.OPEN) {
		host.send(JSON.stringify(data)); // for sending to host
            } else {
                console.warn(`[${new Date().toLocaleString()}] No active host found for room: ${room}. Ignoring guest update.`);
            }
            // broadcast to all except sender
            rooms[room].guests.forEach(guest => {
                if (guest.readyState === WebSocket.OPEN && guest !== ws) {
                    guest.send(JSON.stringify(data));
                }
            });
	}
    } else if (data.type === "fullState") {
        // Verify sender is the host of the room
        const room = clientRoom.get(ws);
        const roomData = rooms[room];

        if (!roomData) {
            console.warn(`[${new Date().toLocaleString()}] Room not found for fullState message`);
            return;
        }
        if (ws !== roomData.host) {
            console.warn(`[${new Date().toLocaleString()}] Unauthorized client tried to send fullState for room ${room}`);
            return;  // Ignore malicious or mistaken message
        }

        const targetGuest = [...roomData.guests].find(g => g.guestId === data.targetGuestId);
        if (targetGuest && targetGuest.readyState === WebSocket.OPEN) {
	    console.log(`[${new Date().toLocaleString()}] Host ${ws.hostId} sent state to guest ${data.targetGuestId}`);
	    // Spread the data to ensure currentPage and other fields are included
            targetGuest.send(JSON.stringify({
                ...data,           // Includes pages, currentPage, hostWidth, hostHeight, etc.
                type: "fullState"  // Ensure type is correct for the guest listener
            }));
        } else {
	    console.warn(`[${new Date().toLocaleString()}] Target guest ${data.targetGuestId} not found or connection not open`);
        }
    } else if (data.type === "fullBroadcast") {
        // Broadcast full state to ALL guests in the room
        const room = clientRoom.get(ws);
        const roomData = rooms[room];

        if (!roomData) {
            console.warn(`[${new Date().toLocaleString()}] Room not found for fullBroadcast message`);
            return;
        }
        if (ws !== roomData.host) {
            console.warn(`[${new Date().toLocaleString()}] Unauthorized client tried to send fullBroadcast for room ${room}`);
            return;
        }

        console.log(`[${new Date().toLocaleString()}] Host ${ws.hostId} broadcasting full state to all guests in room ${room}`);
        // Create the message once to save CPU cycles
        const broadcastMessage = JSON.stringify({
            ...data,           // Spread everything (pages, hostWidth, currentPage, etc.)
            type: "fullState"  // Ensure the guest sees it as 'fullState'
        });

        roomData.guests.forEach(guest => {
            if (guest.readyState === WebSocket.OPEN) {
                guest.send(broadcastMessage);
            }
        });
    }
    });

    // This will be triggered regardless of how the client disconnects:
    // If the client calls ws.close()
    // If the browser tab is closed
    // If there’s a network failure or timeout
    // If your server calls ws.terminate() or ws.close()
    // If the connection drops due to idle timeout
    ws.on("close", () => {
        const room = clientRoom.get(ws);
        if (room && rooms[room]) {
            // If this was the host, remove it.
            if (ws.role === "host" && rooms[room].host === ws) {
                console.log(`[${new Date().toLocaleString()}] Client ${ws.hostId} disconnected`);
                rooms[room].host = null;
                console.log(`[${new Date().toLocaleString()}] Setting Host ${ws.hostId} to NULL`);
            } else if (ws.role === "guest") {
                console.log(`[${new Date().toLocaleString()}] Client ${ws.guestId} disconnected`);
                rooms[room].guests.delete(ws);
                sendViewCount(room);
	    }
            if (rooms[room].host === null && rooms[room].guests.size === 0) {
                delete rooms[room]; // Cleanup the room if empty.
            }
        }
        clientRoom.delete(ws);
    });

    // ws reports a bad frame (unmasked, oversized, invalid UTF-8) as an 'error'
    // event on the socket and then closes it. With no listener that event is
    // thrown, and the uncaughtException handler above exits the whole server.
    ws.on("error", (err) => {
        console.error(`[${new Date().toLocaleString()}] WebSocket error:`, err.message);
    });

});

wss.on('error', (err) => {
    console.error(`[${new Date().toLocaleString()}] WSS Global Error:`, err);
});

server.on('error', (e) => {
    if (e.code === 'EADDRINUSE') {
        console.error(`[${new Date().toLocaleString()}] Error: Port 3003 is already in use by another process.`);
    } else {
        console.error(`[${new Date().toLocaleString()}] Drawing Board Server Error:`, e);
    }
    process.exit(1);
});

// the drawing board listens on port 3003.
server.listen(3003, () => {
  console.log(`[${new Date().toLocaleString()}] Drawing Board WS server running on ${scheme}://localhost:3003`);
});
