# Copyright 2024 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Robust port forwarding over paramiko.

Modified version of zmq.ssh.forward.py to handle abrupt socket closures (e.g.,
gRPC server restarts) without raising "Bad file descriptor" or "Socket closed"
exceptions, and without calling `select.select()` on Paramiko channels.
"""

from __future__ import annotations

import contextlib
import socket
import socketserver
import threading
from typing import cast

from mobly import logger as mobly_logger
import paramiko

# Maximum bytes read per recv() call. 4 KiB matches a standard memory page and
# avoids splitting >1 KiB framed packets across multiple SSH channel messages.
_BUFFER_SIZE = 4096

# Timeout in seconds for blocking socket and channel I/O so relay loops wake up
# periodically to check SSH transport health and teardown signals.
_IO_TIMEOUT_SEC = 1.0

# Maximum time in seconds to wait for the peer relay thread to exit after
# signaling teardown (exceeds _IO_TIMEOUT_SEC so a blocked recv() can exit).
_RELAY_JOIN_TIMEOUT_SEC = 5.0

# Expected socket, stream, and SSH errors during tunnel setup, relay, and
# teardown.
_TUNNEL_ERRORS = (
    OSError,
    EOFError,
    paramiko.SSHException,
)


class ForwardServer(socketserver.ThreadingTCPServer):
  """A TCP server that forwards requests to a remote host.

  This class is a copy of zmq.ssh.forward.ForwardServer with the following
  changes:
  - daemon_threads is set to True to prevent the server from blocking the
    program from exiting.
  - allow_reuse_address is set to True to allow the server to be restarted
    multiple times without getting an "Address already in use" error.
  - handle_error is overridden to catch and log exceptions from the request
    handler.
  """

  daemon_threads = True
  allow_reuse_address = True

  def handle_error(self, request, client_address):
    handler_class = cast(Handler, self.RequestHandlerClass)
    logger = getattr(handler_class, 'logger', None)
    if logger:
      logger.debug(
          'Exception occurred during processing of request from %s for tunnel'
          ' to %s:%s',
          client_address,
          getattr(handler_class, 'chain_host', 'unknown'),
          getattr(handler_class, 'chain_port', 'unknown'),
          exc_info=True,
      )

    else:
      super().handle_error(request, client_address)


class Handler(socketserver.BaseRequestHandler):
  """Handles a single forwarded connection.

  Uses dedicated blocking relay loops per direction instead of `select.select`
  so Paramiko's `Channel.fileno()` is never called and its racy `PosixPipe` is
  never created.
  """

  ssh_transport: paramiko.Transport
  chain_host: str
  chain_port: int
  request: socket.socket
  logger: mobly_logger.PrefixLoggerAdapter

  def setup(self) -> None:
    """Configures a per-port prefix logger for this forwarded connection."""
    self.logger = mobly_logger.PrefixLoggerAdapter(
        self.logger,
        {
            mobly_logger.PrefixLoggerAdapter.EXTRA_KEY_LOG_PREFIX: (
                f'[SSHForwardServer|{self.chain_port}]'
            )
        },
    )

  def _unblock_tunnel(
      self, chan: paramiko.Channel, stop_event: threading.Event
  ) -> None:
    """Signals teardown and interrupts blocking I/O on both endpoints."""
    stop_event.set()
    with contextlib.suppress(OSError):
      self.request.shutdown(socket.SHUT_RDWR)
    with contextlib.suppress(*_TUNNEL_ERRORS):
      chan.close()

  def _relay(
      self,
      src: socket.socket | paramiko.Channel,
      dst: socket.socket | paramiko.Channel,
      direction: str,
      stop_event: threading.Event,
      chan: paramiko.Channel,
  ) -> None:
    """Forwards bytes from `src` to `dst` until EOF, error, or teardown."""
    try:
      while not stop_event.is_set():
        if not self.ssh_transport.is_active():
          self.logger.debug('SSH Transport is inactive, closing tunnel.')
          break
        try:
          data = src.recv(_BUFFER_SIZE)
        except TimeoutError:
          continue
        if not data or stop_event.is_set():
          break
        dst.sendall(data)
    except _TUNNEL_ERRORS as e:
      if not stop_event.is_set():
        self.logger.debug('%s relay failed: %r', direction, e)
    finally:
      self._unblock_tunnel(chan, stop_event)

  def handle(self) -> None:
    """Opens the remote SSH channel and relays traffic bidirectionally."""
    try:
      client_addr = self.request.getpeername()
      chan = self.ssh_transport.open_channel(
          'direct-tcpip',
          (self.chain_host, self.chain_port),
          client_addr,
      )
    except _TUNNEL_ERRORS as e:
      self.logger.debug(
          'Incoming request to %s:%d failed: %r',
          self.chain_host,
          self.chain_port,
          e,
      )
      return

    if chan is None:
      self.logger.debug(
          'Incoming request to %s:%d was rejected by the SSH server.',
          self.chain_host,
          self.chain_port,
      )
      return

    try:
      self.logger.debug(
          'Connected! Tunnel open %r -> %r -> %r',
          client_addr,
          chan.getpeername(),
          (self.chain_host, self.chain_port),
      )
      # Set small timeouts so relay threads do not block indefinitely if the
      # transport is severed without closing the peer endpoint.
      self.request.settimeout(_IO_TIMEOUT_SEC)
      chan.settimeout(_IO_TIMEOUT_SEC)

      stop_event = threading.Event()
      remote_to_local = threading.Thread(
          target=self._relay,
          args=(chan, self.request, 'Remote -> Local', stop_event, chan),
          name=f'SSHForward|{self.chain_port}',
          daemon=True,
      )
      remote_to_local.start()
      try:
        self._relay(self.request, chan, 'Local -> Remote', stop_event, chan)
      finally:
        remote_to_local.join(timeout=_RELAY_JOIN_TIMEOUT_SEC)
        if remote_to_local.is_alive():
          self.logger.debug(
              'Peer relay thread did not exit within %.1fs.',
              _RELAY_JOIN_TIMEOUT_SEC,
          )
    except _TUNNEL_ERRORS as e:
      self.logger.debug('General tunnel loop error: %r', e)
    finally:
      # Cleanup resources individually to ensure one failure doesn't prevent
      # the other from closing.
      with contextlib.suppress(*_TUNNEL_ERRORS):
        chan.close()
      with contextlib.suppress(OSError):
        self.request.close()
      self.logger.debug('Tunnel closed')
