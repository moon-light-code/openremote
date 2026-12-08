package app.openremote.android

import android.app.Application

class OpenRemoteApp : Application() {

    lateinit var repository: OpenRemoteRepository
        private set

    override fun onCreate() {
        super.onCreate()
        repository = OpenRemoteRepository(this)
    }
}
