import os

from blind_compute.client import ClientSession


def main() -> None:
    session = ClientSession()
    print(f"Client PID {os.getpid()}")
    for operation, first, second in (
        ("add", 73, 7),
        ("subtract", 73, 7),
        ("multiply", 20, 5),
    ):
        result = session.calculate(operation, first, second, mode="worker")
        worker = result.worker
        if worker is None or not result.verified:
            raise SystemExit(f"{operation} verification FAILED")
        print(
            f"{operation}({first}, {second}) = {result.decrypted}  PASSED  "
            f"worker PID {worker.pid}  request {worker.request_bytes} bytes  "
            f"response {worker.response_bytes} bytes"
        )


if __name__ == "__main__":
    main()
