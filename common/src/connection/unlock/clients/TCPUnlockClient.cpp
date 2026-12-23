#include "TCPUnlockClient.h"
#include "TcpAddressPlan.h"

#include "connection/SocketDefs.h"
#include "connection/stream/SocketStream.h"
#include "storage/AppSettings.h"

#ifdef WINDOWS
#include <Ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/tcp.h>
#endif

TCPUnlockClient::TCPUnlockClient(const PairedDevice &device) : BaseUnlockConnection(device) {
  m_Port = device.tcpPort;
  m_ClientSocket = (SOCKET)SOCKET_INVALID;
  m_IsRunning = false;
}

bool TCPUnlockClient::Start() {
  if(m_IsRunning)
    return true;

  WSA_STARTUP
  m_IsRunning = true;
  SetPhase(UnlockPhase::CLIENT_CONNECTING);
  m_AcceptThread = std::thread([this]() {
    try {
      ConnectThread();
    } catch(const std::exception &ex) {
      spdlog::error("TCP client failed: {}", ex.what());
      m_UnlockState = UnlockState::UNK_ERROR;
      m_IsRunning = false;
      SOCKET_CLOSE(m_ClientSocket);
    }
  });
  return true;
}

void TCPUnlockClient::Stop() {
  m_IsRunning = false;
  if(m_AcceptThread.joinable())
    m_AcceptThread.join();
}

void TCPUnlockClient::ConnectThread() {
  auto settings = AppSettings::Get();
  const auto &device = m_PairedDevice;
  bool connected = TcpAddressPlan::Try(device.ipAddress, device.secondaryIpAddress, device.lastSuccessfulIpAddress,
                                       settings.clientConnectTimeout, settings.clientConnectRetries,
                                       [this](const std::string &address, uint32_t timeout) {
                                         return !m_IsRunning || ConnectToAddress(address, timeout);
                                       });
  if(!connected)
    m_UnlockState = UnlockState::CONNECT_ERROR;
  m_IsRunning = false;
}

bool TCPUnlockClient::ConnectToAddress(const std::string &ipAddress, uint32_t timeoutSeconds) {
  auto settings = AppSettings::Get();
  bool connected = false;
  struct sockaddr_in serv_addr{};
  serv_addr.sin_family = AF_INET;
  serv_addr.sin_port = htons((u_short)m_Port);
  if(inet_pton(AF_INET, ipAddress.c_str(), &serv_addr.sin_addr) <= 0) {
    spdlog::error("Invalid IP address.");
    return false;
  }

  if((m_ClientSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) == SOCKET_INVALID) {
    spdlog::error("socket() failed. (Code={})", SOCKET_LAST_ERROR);
    return false;
  }

  int opt = 1;
  int error = 0;
  socklen_t errorLen = sizeof(error);
  if(!SetSocketRWTimeout(m_ClientSocket, settings.clientSocketTimeout)) {
    spdlog::error("Failed setting R/W timeout for socket. (Code={})", SOCKET_LAST_ERROR);
    goto threadEnd;
  }
  if(!SetSocketBlocking(m_ClientSocket, false)) {
    spdlog::error("Failed setting socket to non-blocking mode. (Code={})", SOCKET_LAST_ERROR);
    goto threadEnd;
  }
  if(setsockopt(m_ClientSocket, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&opt), sizeof(opt))) {
    spdlog::error("setsockopt(TCP_NODELAY) failed. (Code={})", SOCKET_LAST_ERROR);
    goto threadEnd;
  }

  if(connect(m_ClientSocket, reinterpret_cast<struct sockaddr *>(&serv_addr), sizeof(serv_addr)) < 0) {
    auto error = SOCKET_LAST_ERROR;
    if(error != SOCKET_ERROR_IN_PROGRESS && error != SOCKET_ERROR_WOULD_BLOCK) {
      spdlog::error("connect() failed. (Code={})", error);
      goto threadEnd;
    }
  }
  if(WaitForConnection(m_ClientSocket, timeoutSeconds, m_IsRunning) <= 0 || !m_IsRunning)
    goto threadEnd;
  if(getsockopt(m_ClientSocket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&error), &errorLen) < 0 || error != 0)
    goto threadEnd;

  connected = true;
  m_PairedDevice.lastSuccessfulIpAddress = ipAddress;
  {
    SocketStream stream(m_ClientSocket, &m_IsRunning, settings.clientSocketTimeout);
    PerformAuthFlow(stream);
  }
  if(!m_IsRunning && m_Phase == UnlockPhase::PHONE_UNLOCKING)
    SocketWrite(m_ClientSocket, "CLOSE", 5);

threadEnd:
  SOCKET_CLOSE(m_ClientSocket);
  m_ClientSocket = (SOCKET)SOCKET_INVALID;
  return connected;
}
