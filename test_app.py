import unittest
from unittest.mock import patch, MagicMock
import socket
import ipaddress
from app import is_valid_ip, is_valid_network, scan_port

class TestNetworkEnumeration(unittest.TestCase):

    def test_is_valid_ip_valid(self):
        self.assertTrue(is_valid_ip('192.168.1.1'))
        self.assertTrue(is_valid_ip('10.0.0.1'))
        self.assertTrue(is_valid_ip('127.0.0.1'))

    def test_is_valid_ip_invalid(self):
        self.assertFalse(is_valid_ip('256.1.1.1'))
        self.assertFalse(is_valid_ip('192.168.1'))
        self.assertFalse(is_valid_ip('invalid'))

    def test_is_valid_network_valid(self):
        self.assertTrue(is_valid_network('192.168.1.0/24'))
        self.assertTrue(is_valid_network('10.0.0.0/8'))
        self.assertTrue(is_valid_network('192.168.1.1'))

    def test_is_valid_network_invalid(self):
        self.assertFalse(is_valid_network('192.168.1.256/24'))
        self.assertFalse(is_valid_network('invalid'))

    @patch('socket.socket')
    def test_scan_port_open(self, mock_socket):
        mock_sock = MagicMock()
        mock_socket.return_value.__enter__.return_value = mock_sock
        mock_sock.connect_ex.return_value = 0
        with patch('socket.getservbyport', return_value='http'):
            results = []
            scan_port('192.168.1.1', 80, results)
            self.assertEqual(results, [(80, 'http')])

    @patch('socket.socket')
    def test_scan_port_closed(self, mock_socket):
        mock_sock = MagicMock()
        mock_socket.return_value.__enter__.return_value = mock_sock
        mock_sock.connect_ex.return_value = 1  # Connection failed
        results = []
        scan_port('192.168.1.1', 80, results)
        self.assertEqual(results, [])

    @patch('socket.socket')
    def test_scan_port_exception(self, mock_socket):
        mock_sock = MagicMock()
        mock_socket.return_value.__enter__.return_value = mock_sock
        mock_sock.connect_ex.side_effect = Exception('Connection error')
        results = []
        scan_port('192.168.1.1', 80, results)
        self.assertEqual(results, [])

if __name__ == '__main__':
    unittest.main()