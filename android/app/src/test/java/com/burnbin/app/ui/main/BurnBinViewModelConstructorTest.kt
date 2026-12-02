package com.burnbin.app.ui.main

import android.app.Application
import java.lang.reflect.Modifier
import org.junit.Assert.assertTrue
import org.junit.Test

class BurnBinViewModelConstructorTest {

  @Test
  fun burnBinViewModel_exposesPublicSingleArgApplicationConstructor() {
    val ctor = BurnBinViewModel::class.java.getConstructor(Application::class.java)
    assertTrue("Expected public BurnBinViewModel(Application) constructor", Modifier.isPublic(ctor.modifiers))
  }
}
