"""Remote Displays' Address field: what it shows and what changing it runs. Same stand-ins as
test_app_windows.py (HOME a temp folder, ft-layout not run). Needs PySide6 and Kirigami.

  python3 remote-displays/test/test_host_address.py
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_app_windows import ADDRESS, Base, items, set_hosts, spin  # noqa: E402
import ft_settings  # noqa: E402
from PySide6.QtCore import QMetaObject  # noqa: E402
from PySide6.QtQml import QQmlApplicationEngine  # noqa: E402


class Backend(Base):
    def test_it_runs_ft_layout(self):
        set_hosts({"name": "PC", "address": ADDRESS})
        self.b.setAddress("PC", " 192.0.2.99 ")
        self.assertEqual(self.ran, [("remote", "host", "PC", "address=192.0.2.99")])

    def test_what_is_no_address(self):
        said = []
        self.b.message.connect(lambda text, error: said.append((text, error)))
        for bad in ("", "a b", "x;y", "a" * 65):
            self.b.setAddress("PC", bad)
        self.assertEqual((self.ran, len(said), all(e for _, e in said)), ([], 4, True))


class Page(Base):
    def test_the_field(self):
        set_hosts({"name": "PC", "address": ADDRESS})
        engine, warnings = QQmlApplicationEngine(), []
        engine.warnings.connect(lambda ws: warnings.extend(w.toString() for w in ws))
        settings = ft_settings.Settings(start="remote-displays", backends={"remote": self.b})
        if not ft_settings.load(engine, settings):
            self.skipTest("main.qml didn't load here (no Kirigami?): " + "; ".join(warnings[:3]))
        spin(0.5)
        field = items(engine.rootObjects()[0], "hostAddress")[0]
        self.assertEqual(field.property("text"), ADDRESS)
        QMetaObject.invokeMethod(field, "editingFinished")
        self.assertEqual(self.ran, [])   # unchanged
        field.setProperty("text", "192.0.2.99")
        QMetaObject.invokeMethod(field, "editingFinished")
        self.assertEqual(self.ran, [("remote", "host", "PC", "address=192.0.2.99")])


if __name__ == "__main__":
    unittest.main()
