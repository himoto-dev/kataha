#include <Poco/Net/ServerSocket.h>
#include <Poco/Net/StreamSocket.h>
#include <Poco/Net/SocketAddress.h>
#include <iostream>
#include <string>

// Mirrors SocketCommServer::execute() (src/server/comm/socketcommserver.cpp):
// bind(SocketAddress("127.0.0.1","0"), true, true) -> listen() -> acceptConnection() loop
int main() {
    Poco::Net::ServerSocket ss;
    ss.bind(Poco::Net::SocketAddress("127.0.0.1", "0"), true, true);
    ss.listen();
    std::cout << "PORT " << ss.address().port() << std::endl;
    for (int i = 0; i < 3; ++i) {
        Poco::Net::StreamSocket s = ss.acceptConnection();
        char buf[4096];
        int n = s.receiveBytes(buf, sizeof buf);
        std::cout << "ACCEPT#" << i << " RECV " << n << " " << std::string(buf, n > 0 ? n : 0) << std::endl;
        if (n > 0) s.sendBytes(buf, n);
    }
    return 0;
}
