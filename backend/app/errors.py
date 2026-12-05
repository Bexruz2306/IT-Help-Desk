"""API xatolari — barcha javoblar bir xil JSON ko'rinishida: {"error": kod, "message": matn}."""
from __future__ import annotations


class ApiError(Exception):
    def __init__(self, status: int, error: str, message: str, **extra):
        super().__init__(message)
        self.status = status
        self.error = error
        self.message = message
        self.extra = extra

    def body(self) -> dict:
        return {"error": self.error, "message": self.message, **self.extra}


def bad_request(message: str, **extra) -> ApiError:
    return ApiError(400, "bad_request", message, **extra)


def not_found(message: str = "Topilmadi") -> ApiError:
    return ApiError(404, "not_found", message)
