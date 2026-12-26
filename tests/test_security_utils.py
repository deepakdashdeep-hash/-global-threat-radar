import unittest

from security_utils import html_text


class HtmlTextTests(unittest.TestCase):
    def test_escapes_html_markup_as_text(self):
        value = '<img src=x onerror="alert(1)">'
        escaped = html_text(value)
        self.assertEqual(escaped, '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;')
        self.assertNotIn("<img", escaped)

    def test_escapes_ampersand_and_quotes(self):
        self.assertEqual(html_text("A & B 'test'"), "A &amp; B &#x27;test&#x27;")

    def test_plain_text_is_preserved(self):
        self.assertEqual(html_text("89.19.223.126"), "89.19.223.126")


if __name__ == "__main__":
    unittest.main()
