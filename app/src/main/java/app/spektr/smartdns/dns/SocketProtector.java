package app.spektr.smartdns.dns;

import java.net.DatagramSocket;
import java.net.Socket;

/**
 * Abstraction over Android VpnService.protect() so sockets bypass the local TUN interface.
 */
public interface SocketProtector {
    boolean protect(Socket socket);
    boolean protect(DatagramSocket socket);

    SocketProtector NOOP = new SocketProtector() {
        @Override
        public boolean protect(Socket socket) {
            return true;
        }

        @Override
        public boolean protect(DatagramSocket socket) {
            return true;
        }
    };
}
