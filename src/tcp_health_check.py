"""Health check functions for monitoring TCP servers and sending alert when required."""

import argparse
import enum
import json
import logging
import os
import socket
import sys
import time
from logging.handlers import TimedRotatingFileHandler

PROTOCOL_VERSION = "1.0"
# Consul kills a check after its timeout, so never wait on the receiver for longer than this.
SOCKET_TIMEOUT = 3
# A run that only queries has no nic-down or nic-up to send, so it can wait longer for the
# reply without risking the write of the reconciled state.
QUERY_TIMEOUT = 6
# With no state file there is nothing on disk to say a nic-down may have been lost, so the
# receiver is asked this often in that case.
NO_STATE_QUERY_INTERVAL = 600


class NetworkStatus(enum.Enum):
    """Enum for network interface status."""

    NIC_DOWN = "nic-down"
    NIC_UP = "nic-up"
    QUERY = "query"


def read_state(state_file: str) -> dict:
    """Read the persisted health check state.

    Args:
        state_file: Path to the state file.

    Returns:
        dict: ``{"failure_count": int, "alert_sent": bool, "success_count": int}``.
        Missing or unreadable files give the defaults (no failures, no alert sent).
    """
    state = {
        "failure_count": 0,
        "alert_sent": False,
        "success_count": 0,
        "was_failing": False,
        "last_query_time": 0.0,
        "exists": False,
        "readable": False,
    }
    try:
        if os.path.exists(state_file):
            state["exists"] = True
            with open(state_file, "r") as f:
                state_data = json.load(f)
                state["failure_count"] = state_data.get("failure_count", 0)
                state["alert_sent"] = bool(state_data.get("alert_sent", False))
                state["success_count"] = state_data.get("success_count", 0)
                state["was_failing"] = bool(state_data.get("was_failing", False))
                state["last_query_time"] = float(state_data.get("last_query_time", 0.0))
                state["readable"] = True
    except Exception as e:
        logging.warning(f"Failed to read state file: {e}")
    return state


def write_state(
    state_file: str,
    failure_count: int,
    alert_sent: bool,
    success_count: int = 0,
    was_failing: bool = False,
    last_query_time: float = 0.0,
) -> bool:
    """Write the health check state.

    The file is replaced atomically: Consul kills a check that overruns its timeout, and a
    half-written file would lose ``alert_sent`` and with it the nic-up.

    Args:
        state_file: Path to the state file.
        failure_count: The failure count to write.
        alert_sent: Whether a nic-down alert was sent (or attempted) and not yet cleared by nic-up.
        success_count: Consecutive successful checks since the nic-down was sent.
        was_failing: Whether this run found the network unreachable.
        last_query_time: When the receiver was last asked for its record.

    Returns:
        bool: True if write was successful, False otherwise.
    """
    tmp_file = f"{state_file}.tmp"
    try:
        with open(tmp_file, "w") as f:
            json.dump(
                {
                    "failure_count": failure_count,
                    "alert_sent": alert_sent,
                    "success_count": success_count,
                    "was_failing": was_failing,
                    "last_query_time": last_query_time,
                },
                f,
            )
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_file, state_file)
        return True
    except Exception as e:
        logging.warning(f"Failed to write state file: {e}")
        return False


def read_failure_count(state_file: str) -> int:
    """Read failure count from state file.

    Args:
        state_file: Path to the state file.

    Returns:
        int: The failure count, or 0 if file doesn't exist or can't be read.
    """
    return read_state(state_file)["failure_count"]


def write_failure_count(state_file: str, failure_count: int) -> bool:
    """Write failure count to state file, keeping the rest of the state.

    Args:
        state_file: Path to the state file.
        failure_count: The failure count to write.

    Returns:
        bool: True if write was successful, False otherwise.
    """
    state = read_state(state_file)
    return write_state(
        state_file,
        failure_count,
        state["alert_sent"],
        state["success_count"],
        state["was_failing"],
        state["last_query_time"],
    )


def _exchange(
    socket_path: str, status: NetworkStatus, timeout: float = SOCKET_TIMEOUT
) -> dict | None:
    """Send a status message to the receiver and return its parsed reply.

    Args:
        socket_path: Path to the Unix socket, relative to SNAP_DATA.
        status: The network status to report or query.
        timeout: Seconds to wait for the reply.

    Returns:
        The parsed reply, or None when the message could not be delivered or the
        receiver answered with an error (for example an older receiver that does
        not know a status), so that the caller can try again later.
    """
    socket_path = os.path.join(os.environ["SNAP_DATA"], socket_path)
    logging.info(f"Sending {status.value} signal via Unix socket at {socket_path}...")
    try:
        message = {
            "version": PROTOCOL_VERSION,
            "timestamp": time.time(),
            "status": status.value,
        }

        json_message = json.dumps(message)
        logging.debug(f"Sending message: {json_message}")

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(socket_path)
            sock.sendall(json_message.encode())

            response = sock.recv(1024).decode().strip()
            logging.info(f"Response: {response}")

            response_data = json.loads(response)
            if response_data.get("status") == "error":
                logging.error(f"Error from server: {response_data.get('message')}")
                return None
        return response_data
    except socket.error as e:
        logging.error(f"Socket error: {e}")
    except Exception as e:
        logging.error(f"Error sending alert signal: {e}")
    return None


def send_nic_down_alert(socket_path: str) -> bool:
    """Send nic down signal through Unix socket.

    Args:
        socket_path: Path to the Unix socket.

    Returns:
        bool: True if the signal was delivered, False otherwise.
    """
    return _exchange(socket_path, NetworkStatus.NIC_DOWN) is not None


def send_nic_up_alert(socket_path: str) -> bool:
    """Send nic up (recovered) signal through Unix socket.

    Args:
        socket_path: Path to the Unix socket.

    Returns:
        bool: True if the signal was delivered, False otherwise.
    """
    return _exchange(socket_path, NetworkStatus.NIC_UP) is not None


def query_receiver(socket_path: str) -> dict | None:
    """Ask the receiver about its fencing record.

    Args:
        socket_path: Path to the Unix socket.

    Returns:
        The receiver's reply with ``evacuation_recorded`` and ``recovery_requested``,
        or None when it cannot be asked (receiver down, or an older receiver that
        does not know queries).
    """
    socket_path = os.path.join(os.environ["SNAP_DATA"], socket_path)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(QUERY_TIMEOUT)
            sock.connect(socket_path)
            sock.sendall(
                json.dumps(
                    {
                        "version": PROTOCOL_VERSION,
                        "timestamp": time.time(),
                        "status": NetworkStatus.QUERY.value,
                    }
                ).encode()
            )
            response = json.loads(sock.recv(4096).decode().strip())
    except Exception as e:
        logging.info(f"Could not query the receiver: {e}")
        return None
    if response.get("status") == "error":
        logging.debug(f"Receiver cannot answer queries: {response.get('message')}")
        return None
    return response


def _any_server_unreachable(servers: list[str]) -> bool:
    """Return True if a TCP connection to any of the servers fails."""
    unreachable = False
    for server in servers:
        host, port = server.split(":")
        port = int(port)

        try:
            with socket.create_connection((host, port), timeout=2):
                logging.info(f"Network is reachable on {server}")
        except (socket.timeout, socket.error) as e:
            logging.warning(f"Network is not reachable on {server}: {e}")
            unreachable = True
    return unreachable


def _on_failure(
    state: dict, socket_path: str | None, monitoring_samples: int, state_file: str | None
) -> dict:
    """Update the failure count and send nic-down once the threshold is reached.

    The ``alert_sent`` flag is persisted *before* the nic-down is sent. Consul kills a
    check that overruns its timeout, and the probe plus the ack wait can consume the
    whole budget; if the process died mid-send with the flag still unsaved, the
    recovery nic-up would be lost and the node would stay stuck. The receiver treats
    a nic-up with no recorded evacuation as a no-op, so a nic-down that never landed
    is harmless.

    Returns:
        dict: The new state. A failed check also ends any run of successful ones.
    """
    failure_count = state["failure_count"] + 1
    alert_sent = state["alert_sent"]
    logging.info(f"Health check failed. Failure count: {failure_count}/{monitoring_samples}")

    if failure_count < monitoring_samples:
        logging.info(f"Failure threshold not reached yet ({failure_count}/{monitoring_samples})")
    elif not socket_path:
        logging.error("Cannot send alert: socket_path is required but was not provided")
    else:
        # The receiver acts on nic-down before replying, so the action may have
        # happened even if the ack timed out. Mark the alert as sent optimistically
        # so a delayed ack can never suppress the recovery nic-up.
        alert_sent = True
        # The count is reset only once the alert is safely on disk. If the write
        # fails, the old file is left as it was: it keeps a non-zero count (or the
        # was_failing marker from an earlier run), which tells the next healthy
        # check to reconcile with the receiver.
        new_state = {
            "failure_count": 0,
            "alert_sent": alert_sent,
            "success_count": 0,
            "was_failing": True,
            "last_query_time": state["last_query_time"],
        }
        # Persist the flag before sending: if Consul kills us during the send/ack wait
        # the recovery nic-up must survive. Best-effort; a failed write only risks a
        # lost nic-up, not a duplicate action on the receiver.
        if state_file and not write_state(state_file, **new_state):
            logging.error("Failed to persist alert_sent before sending nic-down")
            failure_count = state["failure_count"]
        else:
            failure_count = 0
        if not send_nic_down_alert(socket_path):
            logging.warning("nic-down ack not received (receiver may have acted anyway)")

    return {
        "failure_count": failure_count,
        "alert_sent": alert_sent,
        "success_count": 0,
        "was_failing": True,
        "last_query_time": state["last_query_time"],
    }


def _on_success(state: dict, socket_path: str | None, monitoring_samples: int) -> dict:
    """Count a healthy check and send nic-up once the network has stayed up.

    The nic-up is only sent after ``monitoring_samples`` consecutive successful checks,
    like the nic-down needs consecutive failures, so that a flapping link does not
    restart nova-compute on every blip. If the nic-up cannot be delivered the flag is
    kept, so the next check retries.

    A failed state write can lose ``alert_sent`` while the receiver still holds an
    evacuation record. So on the first healthy check after a failure, or when the
    state file could not be read, the receiver is asked whether it is waiting for a
    nic-up. A run that queries never also sends nic-up: each run has at most one slow
    step, so it stays within the Consul check timeout.

    Returns:
        dict: The new state.
    """
    alert_sent = state["alert_sent"]
    success_count = state["success_count"]
    if state["failure_count"] > 0:
        logging.info("Network is reachable. Resetting failure count.")

    reconciled = False
    queried = False
    state_unreadable = state["exists"] and not state["readable"]
    due = time.time() - state["last_query_time"] >= NO_STATE_QUERY_INTERVAL
    if not alert_sent and socket_path and (state["was_failing"] or state_unreadable or due):
        queried = True
        record = query_receiver(socket_path)
        if record and record.get("awaiting_nic_up"):
            logging.info("Receiver is waiting for a nic-up; arming the recovery nic-up")
            alert_sent = True
            reconciled = True

    if alert_sent:
        success_count += 1
        logging.info(f"Network recovered. Success count: {success_count}/{monitoring_samples}")
        if success_count >= monitoring_samples and socket_path and not reconciled:
            if send_nic_up_alert(socket_path):
                alert_sent = False
                success_count = 0
    else:
        success_count = 0

    return {
        "failure_count": 0,
        "alert_sent": alert_sent,
        "success_count": success_count,
        "was_failing": False,
        "last_query_time": time.time() if queried else state["last_query_time"],
    }


def tcp_check(
    servers: list[str],
    socket_path: str | None,
    monitoring_samples: int = 3,
    state_file: str | None = None,
) -> None:
    """Perform a TCP health check on a list of servers.

    Sends nic-down after ``monitoring_samples`` consecutive failed checks, and a single
    nic-up after ``monitoring_samples`` consecutive successful checks that follow a
    sent nic-down. The nic-down is treated as sent even if its acknowledgement timed
    out, because the receiver acts before replying, and the ``alert_sent`` flag is
    persisted before the send so a check killed mid-send cannot lose the recovery.

    Args:
        servers: List of servers to check in format "host:port"
        socket_path: Path to the Unix socket.
        monitoring_samples: Number of consecutive failures (or, after an alert,
            successes) before signalling the receiver.
        state_file: Path to file storing failure count state. If None, uses SNAP_DATA/tcp_health_check_state.json
    """
    # Use snap data directory for state file if not specified
    if state_file is None:
        snap_data = os.environ.get("SNAP_DATA", "/tmp")
        state_file = os.path.join(snap_data, "tcp_health_check_state.json")

    state = read_state(state_file)

    if _any_server_unreachable(servers):
        new_state = _on_failure(state, socket_path, monitoring_samples, state_file)
    else:
        new_state = _on_success(state, socket_path, monitoring_samples)

    for run_only in ("exists", "readable"):
        new_state.pop(run_only, None)
        state.pop(run_only, None)
    if new_state != state:
        if not write_state(state_file, **new_state):
            logging.error("Failed to write state file")


def _configure_logging():
    """Configure logging so output is visible when Consul runs this script as a subprocess."""
    fmt = "%(asctime)s %(levelname)s %(message)s"
    datefmt = "%Y-%m-%d %H:%M:%S"
    formatter = logging.Formatter(fmt, datefmt=datefmt)
    logging.basicConfig(
        level=logging.DEBUG, format=fmt, datefmt=datefmt, stream=sys.stderr, force=True
    )
    snap_data = os.environ.get("SNAP_DATA")
    if snap_data:
        log_path = os.path.join(snap_data, "tcp_health_check.log")
        handler = TimedRotatingFileHandler(
            log_path, when="midnight", backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(formatter)
        logging.getLogger().addHandler(handler)


if __name__ == "__main__":
    _configure_logging()

    parser = argparse.ArgumentParser(description="TCP health check for Consul servers")
    parser.add_argument("servers", nargs="+", help="List of servers to check in format host:port")
    parser.add_argument("--socket-path", "-s", help="Path to the Unix socket")
    parser.add_argument(
        "--monitoring-samples",
        "-m",
        type=int,
        default=3,
        help="Number of consecutive failures before sending alert",
    )

    args = parser.parse_args()

    if not args.servers:
        logging.error(
            "Usage: python3 tcp_health_check.py <IP:PORT> [<IP:PORT>...] [--socket-path PATH] [--monitoring-samples N]"
        )
        sys.exit(1)

    tcp_check(args.servers, args.socket_path, args.monitoring_samples)
