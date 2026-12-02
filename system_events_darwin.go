package main

import "github.com/egoist/mygo"

func startSystemLockWatcher(onLock func(string)) (func(), error) {
	stopLock := mygo.Power.OnLockScreen(func() { onLock("screen-lock") })
	stopSleep := mygo.Power.OnSuspend(func() { onLock("sleep") })
	stopWake := mygo.Power.OnResume(func() { onLock("wake") })
	return func() {
		stopLock()
		stopSleep()
		stopWake()
	}, nil
}
