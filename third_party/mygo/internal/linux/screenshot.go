//go:build linux && (amd64 || arm64)

package linux

import "errors"

const screenshotPortal = "org.freedesktop.portal.Screenshot"

var (
	ErrScreenRegionUnavailable = errors.New("region screenshot portal unavailable")
	ErrScreenRegionCanceled    = errors.New("region screenshot portal canceled")
)

// RequestScreenRegion must be invoked on the native thread, as must its callback.
func RequestScreenRegion(done func(string, error)) (string, error) {
	const area = 4
	if portalVersion(screenshotPortal) < 3 {
		return "", ErrScreenRegionUnavailable
	}
	reply, err := portalCall(portalPath, "org.freedesktop.DBus.Properties", "Get",
		tuple(gVariantNewString(cs(screenshotPortal)), gVariantNewString(cs("AvailableTargets"))), "(v)")
	if err != nil {
		return "", ErrScreenRegionUnavailable
	}
	value := gVariantGetChildValue(reply, 0)
	targets := gVariantGetVariant(value)
	supportsArea := goStr(gVariantGetTypeString(targets)) == "u" && gVariantGetUint32(targets)&area != 0
	gVariantUnref(targets)
	gVariantUnref(value)
	gVariantUnref(reply)
	if !supportsArea {
		return "", ErrScreenRegionUnavailable
	}

	return beginPortalRequest(screenshotPortal, "Screenshot", []ptr{gVariantNewString(cs(""))}, []ptr{
		vardictEntry("interactive", gVariantNewBoolean(true)),
		vardictEntry("target", gVariantNewUint32(area)),
	}, func(code uint32, results ptr) {
		if code == 1 {
			done("", ErrScreenRegionCanceled)
			return
		}
		if code != 0 {
			done("", errors.New("region screenshot portal failed"))
			return
		}
		uri := gVariantLookupValue(results, cs("uri"), 0)
		if uri == 0 {
			done("", errors.New("region screenshot portal returned no file"))
			return
		}
		defer gVariantUnref(uri)
		if goStr(gVariantGetTypeString(uri)) != "s" {
			done("", errors.New("region screenshot portal returned an invalid URI"))
			return
		}
		done(goStr(gVariantGetString(uri, nil)), nil)
	})
}

func CancelScreenRegion(path string) {
	if _, open := portalRequests[path]; !open {
		return
	}
	delete(portalRequests, path)
	if reply, err := portalCall(path, "org.freedesktop.portal.Request", "Close", 0, ""); err == nil {
		gVariantUnref(reply)
	}
}
