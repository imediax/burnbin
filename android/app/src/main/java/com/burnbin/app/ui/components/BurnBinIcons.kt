package com.burnbin.app.ui.components

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

object BurnBinIcons {
  private fun strokeIcon(
    name: String,
    block: ImageVector.Builder.() -> Unit,
  ): ImageVector =
    ImageVector.Builder(
      name = name,
      defaultWidth = 24.dp,
      defaultHeight = 24.dp,
      viewportWidth = 24f,
      viewportHeight = 24f,
    ).apply(block).build()

  private val Stroke = SolidColor(Color.Black)

  val Flame: ImageVector by lazy {
    strokeIcon("Flame") {
      path(
        fill = null,
        stroke = Stroke,
        strokeLineWidth = 2f,
        strokeLineCap = StrokeCap.Round,
        strokeLineJoin = StrokeJoin.Round,
        pathFillType = PathFillType.NonZero,
      ) {
        moveTo(12f, 3f)
        curveTo(12.5f, 5.5f, 14f, 7.9f, 16f, 9.5f)
        curveTo(18f, 11.1f, 19f, 13f, 19f, 15f)
        arcTo(7f, 7f, 0f, isMoreThanHalf = true, isPositiveArc = true, 5f, 15f)
        curveTo(5f, 13.8f, 5.4f, 12.7f, 6f, 12f)
        curveTo(6.3f, 13.5f, 7.4f, 14.5f, 8.5f, 14.5f)
        curveTo(9.9f, 14.5f, 11f, 13.4f, 11f, 12f)
        curveTo(11f, 10.6f, 10.5f, 10f, 10f, 9f)
        curveTo(9f, 7f, 9.8f, 5f, 12f, 3f)
        close()
      }
    }
  }

  val Shield: ImageVector by lazy {
    strokeIcon("Shield") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(12f, 22f)
        reflectiveCurveTo(20f, 18f, 20f, 12f)
        verticalLineTo(5f)
        lineTo(12f, 2f)
        lineTo(4f, 5f)
        verticalLineTo(12f)
        curveTo(4f, 18f, 12f, 22f, 12f, 22f)
        close()
        moveTo(9f, 12f)
        lineTo(11f, 14f)
        lineTo(15f, 10f)
      }
    }
  }

  val Lock: ImageVector by lazy {
    strokeIcon("Lock") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(5f, 11f)
        horizontalLineTo(19f)
        arcTo(2f, 2f, 0f, false, true, 21f, 13f)
        verticalLineTo(20f)
        arcTo(2f, 2f, 0f, false, true, 19f, 22f)
        horizontalLineTo(5f)
        arcTo(2f, 2f, 0f, false, true, 3f, 20f)
        verticalLineTo(13f)
        arcTo(2f, 2f, 0f, false, true, 5f, 11f)
        close()
        moveTo(7f, 11f)
        verticalLineTo(7f)
        arcTo(5f, 5f, 0f, false, true, 17f, 7f)
        verticalLineTo(11f)
      }
    }
  }

  val Unlock: ImageVector by lazy {
    strokeIcon("Unlock") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(5f, 11f)
        horizontalLineTo(19f)
        arcTo(2f, 2f, 0f, false, true, 21f, 13f)
        verticalLineTo(20f)
        arcTo(2f, 2f, 0f, false, true, 19f, 22f)
        horizontalLineTo(5f)
        arcTo(2f, 2f, 0f, false, true, 3f, 20f)
        verticalLineTo(13f)
        arcTo(2f, 2f, 0f, false, true, 5f, 11f)
        close()
        moveTo(7f, 11f)
        verticalLineTo(7f)
        arcTo(5f, 5f, 0f, false, true, 16.9f, 6f)
      }
    }
  }

  val Eye: ImageVector by lazy {
    strokeIcon("Eye") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(1f, 12f)
        reflectiveCurveTo(5f, 4f, 12f, 4f)
        reflectiveCurveTo(23f, 12f, 23f, 12f)
        reflectiveCurveTo(19f, 20f, 12f, 20f)
        reflectiveCurveTo(1f, 12f, 1f, 12f)
        close()
        moveTo(15f, 12f)
        arcTo(3f, 3f, 0f, true, true, 9f, 12f)
        arcTo(3f, 3f, 0f, true, true, 15f, 12f)
        close()
      }
    }
  }

  val EyeOff: ImageVector by lazy {
    strokeIcon("EyeOff") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(17.94f, 17.94f)
        arcTo(10.07f, 10.07f, 0f, false, true, 12f, 20f)
        curveTo(5f, 20f, 1f, 12f, 1f, 12f)
        arcTo(18.45f, 18.45f, 0f, false, true, 6.06f, 6.06f)
        moveTo(9.9f, 4.24f)
        arcTo(9.12f, 9.12f, 0f, false, true, 12f, 4f)
        curveTo(19f, 4f, 23f, 12f, 23f, 12f)
        arcTo(18.5f, 18.5f, 0f, false, true, 20.84f, 15.19f)
        moveTo(1f, 1f)
        lineTo(23f, 23f)
      }
    }
  }

  val Copy: ImageVector by lazy {
    strokeIcon("Copy") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(11f, 9f)
        horizontalLineTo(20f)
        arcTo(2f, 2f, 0f, false, true, 22f, 11f)
        verticalLineTo(20f)
        arcTo(2f, 2f, 0f, false, true, 20f, 22f)
        horizontalLineTo(11f)
        arcTo(2f, 2f, 0f, false, true, 9f, 20f)
        verticalLineTo(11f)
        arcTo(2f, 2f, 0f, false, true, 11f, 9f)
        close()
        moveTo(5f, 15f)
        horizontalLineTo(4f)
        arcTo(2f, 2f, 0f, false, true, 2f, 13f)
        verticalLineTo(4f)
        arcTo(2f, 2f, 0f, false, true, 4f, 2f)
        horizontalLineTo(13f)
        arcTo(2f, 2f, 0f, false, true, 15f, 4f)
        verticalLineTo(5f)
      }
    }
  }

  val Check: ImageVector by lazy {
    strokeIcon("Check") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(20f, 6f)
        lineTo(9f, 17f)
        lineTo(4f, 12f)
      }
    }
  }

  val Key: ImageVector by lazy {
    strokeIcon("Key") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(21f, 2f)
        lineTo(15.5f, 7.5f)
        moveTo(11.39f, 11.61f)
        arcTo(5.5f, 5.5f, 0f, true, true, 3.61f, 19.39f)
        arcTo(5.5f, 5.5f, 0f, true, true, 11.39f, 11.61f)
        moveTo(11.39f, 11.61f)
        lineTo(15.5f, 7.5f)
        lineTo(18.5f, 10.5f)
        lineTo(22f, 7f)
        lineTo(19f, 4f)
      }
    }
  }

  val Inbox: ImageVector by lazy {
    strokeIcon("Inbox") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(22f, 12f)
        horizontalLineTo(16f)
        lineTo(14f, 15f)
        horizontalLineTo(10f)
        lineTo(8f, 12f)
        horizontalLineTo(2f)
        moveTo(5.45f, 5.11f)
        lineTo(2f, 12f)
        verticalLineTo(18f)
        arcTo(2f, 2f, 0f, false, false, 4f, 20f)
        horizontalLineTo(20f)
        arcTo(2f, 2f, 0f, false, false, 22f, 18f)
        verticalLineTo(12f)
        lineTo(18.55f, 5.11f)
        arcTo(2f, 2f, 0f, false, false, 16.76f, 4f)
        horizontalLineTo(7.24f)
        arcTo(2f, 2f, 0f, false, false, 5.45f, 5.11f)
        close()
      }
    }
  }

  val Share: ImageVector by lazy {
    strokeIcon("Share") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(21f, 5f)
        arcTo(3f, 3f, 0f, true, true, 15f, 5f)
        arcTo(3f, 3f, 0f, true, true, 21f, 5f)
        moveTo(9f, 12f)
        arcTo(3f, 3f, 0f, true, true, 3f, 12f)
        arcTo(3f, 3f, 0f, true, true, 9f, 12f)
        moveTo(21f, 19f)
        arcTo(3f, 3f, 0f, true, true, 15f, 19f)
        arcTo(3f, 3f, 0f, true, true, 21f, 19f)
        moveTo(8.59f, 13.51f)
        lineTo(15.42f, 17.49f)
        moveTo(15.41f, 6.51f)
        lineTo(8.59f, 10.49f)
      }
    }
  }

  val Paperclip: ImageVector by lazy {
    strokeIcon("Paperclip") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(21.44f, 11.05f)
        lineTo(12.25f, 20.24f)
        arcTo(6f, 6f, 0f, false, true, 3.76f, 11.75f)
        lineTo(12.95f, 2.56f)
        arcTo(4f, 4f, 0f, false, true, 18.61f, 8.22f)
        lineTo(9.41f, 17.41f)
        arcTo(2f, 2f, 0f, false, true, 6.58f, 14.58f)
        lineTo(15.07f, 6.1f)
      }
    }
  }

  val Refresh: ImageVector by lazy {
    strokeIcon("Refresh") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(23f, 4f)
        verticalLineTo(10f)
        horizontalLineTo(17f)
        moveTo(20.49f, 15f)
        arcTo(9f, 9f, 0f, true, true, 18.37f, 5.64f)
        lineTo(23f, 10f)
      }
    }
  }

  val Clock: ImageVector by lazy {
    strokeIcon("Clock") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(22f, 12f)
        arcTo(10f, 10f, 0f, true, true, 2f, 12f)
        arcTo(10f, 10f, 0f, true, true, 22f, 12f)
        moveTo(12f, 6f)
        verticalLineTo(12f)
        lineTo(16f, 14f)
      }
    }
  }

  val AlertTriangle: ImageVector by lazy {
    strokeIcon("AlertTriangle") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(10.29f, 3.86f)
        lineTo(1.82f, 18f)
        arcTo(2f, 2f, 0f, false, false, 3.53f, 21f)
        horizontalLineTo(20.47f)
        arcTo(2f, 2f, 0f, false, false, 22.18f, 18f)
        lineTo(13.71f, 3.86f)
        arcTo(2f, 2f, 0f, false, false, 10.29f, 3.86f)
        close()
        moveTo(12f, 9f)
        verticalLineTo(13f)
        moveTo(12f, 17f)
        horizontalLineTo(12.01f)
      }
    }
  }

  val Close: ImageVector by lazy {
    strokeIcon("Close") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(18f, 6f)
        lineTo(6f, 18f)
        moveTo(6f, 6f)
        lineTo(18f, 18f)
      }
    }
  }

  val Settings: ImageVector by lazy {
    strokeIcon("Settings") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(15f, 12f)
        arcTo(3f, 3f, 0f, true, true, 9f, 12f)
        arcTo(3f, 3f, 0f, true, true, 15f, 12f)
        moveTo(12f, 2f)
        verticalLineTo(4f)
        moveTo(12f, 20f)
        verticalLineTo(22f)
        moveTo(4.93f, 4.93f)
        lineTo(6.34f, 6.34f)
        moveTo(17.66f, 17.66f)
        lineTo(19.07f, 19.07f)
        moveTo(2f, 12f)
        horizontalLineTo(4f)
        moveTo(20f, 12f)
        horizontalLineTo(22f)
        moveTo(4.93f, 19.07f)
        lineTo(6.34f, 17.66f)
        moveTo(17.66f, 6.34f)
        lineTo(19.07f, 4.93f)
      }
    }
  }

  val Activity: ImageVector by lazy {
    strokeIcon("Activity") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(22f, 12f)
        horizontalLineTo(18f)
        lineTo(15f, 21f)
        lineTo(9f, 3f)
        lineTo(6f, 12f)
        horizontalLineTo(2f)
      }
    }
  }

  val Download: ImageVector by lazy {
    strokeIcon("Download") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(21f, 15f)
        verticalLineTo(19f)
        arcTo(2f, 2f, 0f, false, true, 19f, 21f)
        horizontalLineTo(5f)
        arcTo(2f, 2f, 0f, false, true, 3f, 19f)
        verticalLineTo(15f)
        moveTo(7f, 10f)
        lineTo(12f, 15f)
        lineTo(17f, 10f)
        moveTo(12f, 15f)
        verticalLineTo(3f)
      }
    }
  }

  val ChevronDown: ImageVector by lazy {
    strokeIcon("ChevronDown") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(6f, 9f)
        lineTo(12f, 15f)
        lineTo(18f, 9f)
      }
    }
  }

  val ChevronUp: ImageVector by lazy {
    strokeIcon("ChevronUp") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(18f, 15f)
        lineTo(12f, 9f)
        lineTo(6f, 15f)
      }
    }
  }

  val Camera: ImageVector by lazy {
    strokeIcon("Camera") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(23f, 19f)
        arcTo(2f, 2f, 0f, false, true, 21f, 21f)
        horizontalLineTo(3f)
        arcTo(2f, 2f, 0f, false, true, 1f, 19f)
        verticalLineTo(8f)
        arcTo(2f, 2f, 0f, false, true, 3f, 6f)
        horizontalLineTo(7f)
        lineTo(9f, 3f)
        horizontalLineTo(15f)
        lineTo(17f, 6f)
        horizontalLineTo(21f)
        arcTo(2f, 2f, 0f, false, true, 23f, 8f)
        close()
        moveTo(16f, 13f)
        arcTo(4f, 4f, 0f, true, true, 8f, 13f)
        arcTo(4f, 4f, 0f, true, true, 16f, 13f)
      }
    }
  }

  val Paste: ImageVector by lazy {
    strokeIcon("Paste") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(16f, 4f)
        horizontalLineTo(18f)
        arcTo(2f, 2f, 0f, false, true, 20f, 6f)
        verticalLineTo(20f)
        arcTo(2f, 2f, 0f, false, true, 18f, 22f)
        horizontalLineTo(6f)
        arcTo(2f, 2f, 0f, false, true, 4f, 20f)
        verticalLineTo(6f)
        arcTo(2f, 2f, 0f, false, true, 6f, 4f)
        horizontalLineTo(8f)
        moveTo(9f, 2f)
        horizontalLineTo(15f)
        arcTo(1f, 1f, 0f, false, true, 16f, 3f)
        verticalLineTo(5f)
        arcTo(1f, 1f, 0f, false, true, 15f, 6f)
        horizontalLineTo(9f)
        arcTo(1f, 1f, 0f, false, true, 8f, 5f)
        verticalLineTo(3f)
        arcTo(1f, 1f, 0f, false, true, 9f, 2f)
        close()
      }
    }
  }

  val Sparkles: ImageVector by lazy {
    strokeIcon("Sparkles") {
      path(stroke = Stroke, strokeLineWidth = 2f, strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round) {
        moveTo(12f, 3f)
        lineTo(13.9f, 8.8f)
        lineTo(19.7f, 10.7f)
        lineTo(13.9f, 12.6f)
        lineTo(12f, 18.4f)
        lineTo(10.1f, 12.6f)
        lineTo(4.3f, 10.7f)
        lineTo(10.1f, 8.8f)
        close()
      }
    }
  }
}
