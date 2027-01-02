package web

import "testing"

func TestSoftwareAccess(t *testing.T) {
	admin := fixture(t)
	admin.login("admin", "", 200)
	admin.call("software/check", object{"url": "https://example.org"}, 400)
	admin.call("software/install", object{"version": "2.2.1", "command": "install"}, 400)
	admin.call("software/install", object{"version": "2.0.2"}, 400)
	admin.call("users/create", object{"username": "reader", "role": "viewer", "newPassword": pass, "password": pass}, 200)
	// A cached grant must not be sufficient.
	admin.call("software/install", object{"version": "2.2.999"}, 403)
	admin.call("software/install", object{"version": "2.2.999", "password": "wrong"}, 403)
	viewer := browser{T: t, s: admin.s}
	viewer.login("reader", "", 200)
	viewer.call("software/check", object{}, 403)
	viewer.call("software/install", object{"version": "2.2.999", "password": pass}, 403)
}
