"""MCP Python: verify_mpp_receipt and verify_ap2_payment pass substrate fields through.
Also verifies that standard mode strips them via _strip_substrate."""
from __future__ import annotations

import sys
import unittest
from unittest.mock import MagicMock, patch

_ATT = {"settlement_result": "SETTLED", "settled_payment_ref": "sha256:" + "d" * 64}
_JWS = "header.payload.sig"

_FULL_RESP = {
    "verified": True,
    "settlement_attestation": _ATT,
    "settlement_attestation_jws": _JWS,
}
_MINIMAL_RESP = {"verified": True}


class TestMppReceiptPassthrough(unittest.TestCase):

    def _make_client(self, resp: dict) -> MagicMock:
        client = MagicMock()
        client.verify_mpp_receipt.return_value = resp
        return client

    def _make_args(self) -> MagicMock:
        args = MagicMock()
        args.resource_id = "res-1"
        args.tx_id = "tx1"
        args.network = "algorand_mainnet"
        return args

    def test_substrate_fields_passed_through(self):
        from algovoi_mcp.server import tool_verify_mpp_receipt
        result = tool_verify_mpp_receipt(self._make_client(_FULL_RESP), self._make_args())
        self.assertTrue(result["verified"])
        self.assertEqual(result["settlement_attestation"]["settlement_result"], "SETTLED")
        self.assertEqual(result["settlement_attestation_jws"], _JWS)

    def test_no_attestation_in_response(self):
        from algovoi_mcp.server import tool_verify_mpp_receipt
        result = tool_verify_mpp_receipt(self._make_client(_MINIMAL_RESP), self._make_args())
        self.assertTrue(result["verified"])
        self.assertNotIn("settlement_attestation", result)
        self.assertNotIn("settlement_attestation_jws", result)

    def test_standard_mode_strips_attestation(self):
        from algovoi_mcp.server import _strip_substrate
        result = _strip_substrate({**_FULL_RESP})
        self.assertTrue(result["verified"])
        self.assertNotIn("settlement_attestation", result)
        self.assertNotIn("settlement_attestation_jws", result)


class TestAp2PaymentPassthrough(unittest.TestCase):

    def _make_client(self, resp: dict) -> MagicMock:
        client = MagicMock()
        client.verify_ap2_payment.return_value = resp
        return client

    def _make_args(self) -> MagicMock:
        args = MagicMock()
        args.mandate_id = "mandate-1"
        args.tx_id = "tx2"
        args.network = "algorand_mainnet"
        return args

    def test_substrate_fields_passed_through(self):
        from algovoi_mcp.server import tool_verify_ap2_payment
        result = tool_verify_ap2_payment(self._make_client(_FULL_RESP), self._make_args())
        self.assertTrue(result["verified"])
        self.assertEqual(result["settlement_attestation"]["settlement_result"], "SETTLED")
        self.assertEqual(result["settlement_attestation_jws"], _JWS)

    def test_no_attestation_in_response(self):
        from algovoi_mcp.server import tool_verify_ap2_payment
        result = tool_verify_ap2_payment(self._make_client(_MINIMAL_RESP), self._make_args())
        self.assertTrue(result["verified"])
        self.assertNotIn("settlement_attestation", result)

    def test_standard_mode_strips_attestation(self):
        from algovoi_mcp.server import _strip_substrate
        result = _strip_substrate({**_FULL_RESP})
        self.assertNotIn("settlement_attestation", result)
        self.assertNotIn("settlement_attestation_jws", result)


if __name__ == "__main__":
    unittest.main()
