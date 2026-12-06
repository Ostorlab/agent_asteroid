=== Essential Widgets ===
Contributors: catchplugins, catchthemes, sakinshrestha, pratikshrestha, maheshmaharjan
Donate link: https://catchplugins.com/plugins/essential-widgets-pro/
Tags: widgets, pages, posts, tags, categories
Requires at least: 5.9
Requires PHP: 7.4
Tested up to: 7.2
Stable tag: 3.2.2
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Essential Widgets is a WordPress plugin for widgets that allows you to create and add amazing widgets with high customization option

== Description ==

Essential Widgets - a free WordPress plugin for widgets allows you to create and add interesting widgets on your website to make it more attractive and welcoming. Essential Widgets stays true to the essence of its name and offers exactly what you expect from a widgets plugin—all the “essential” widgets for your website. The plugin has been crafted beautifully to draw the extra attention to the important parts of your website. Essential Widgets provides you with the ability to have more control over the widgets with the various customization options. This free WordPress plugin for widgets allows you to create 7 different interesting widgets on your website. All the 7 widgets provided to you comes with so many customization options and are very easy to use. So, with Essential Widgets plugin, customize the interesting widgets your way and display them anywhere you want on your website to make it more dynamic.

1. EW: Archives
The Archives widget comes with various customization options. Choose a title, limit the number of posts, select the archive type, post type, order and more with the Archives widget.

2. EW: Authors
Displaying the author’s information is kind of a must-have feature if your website has multiple authors. Our new WordPress widgets plugin allows you to add Authors widget. With this widget, you can show the list of the authors on your website, the number of posts, select feed type, and more.

3. EW: Categories
Essential Widgets Pro supports Categories widget. The widget provides you with various customizable options such as the title of the widget, taxonomy option, order option, number of categories to show, display as a list or none, number of posts to display, sort by option, select feed type ton display and display as text or image.

4. EW: Menus
Bored with the same default menu? Our new WordPress plugin for widgets, Essential Widgets Pro supports Menus widget. With the Menus widget filled with various customization options, you can display your menus elegantly anywhere you want on your website.

5. EW: Pages
Display a list of pages with the Pages widget. With various customization options being provided to you, you can showcase the pages that are more important on your website wherever you want with Essential Widgets Pro.

6. EW: Posts
Essential Widgets Pro supports Posts widget. With the widget and its customizable options, you can easily display a list of posts on your website. You can add a title, select the post type, number of items to display, order, sort by, and more.

7. EW: Tags
And last, but definitely not the least, the Tags widget. You can display a list of tags as cloud or list, select the order of the tags, sort by option and the number of items to be displayed. The widget also provides you with more customization options including the unit, separator, search, text type, and more.

== Translations ==

To translate the plugin, use translate.wordpress.org (GlotPress). You only need your WordPress.org account to join the collaborative translation project.

You can translate Essential Widgets on [translate.wordpress.org](https://translate.wordpress.org/projects/wp-plugins/essential-widgets/).

== Installation ==

The easy way (via Dashboard) :

* Go to Plugins > Add New
* Type in the **Essential Widgets** in Search Plugins box
* Click Install Now to install the plugin
* After Installation click activate to start using the **Essential Widgets**
* Go to **Widgets** from Dashboard menu
* Use your desired widgets in your desired widget areas

Not so easy way (via FTP) :

* Download the **Essential Widgets**
* Unarchive **Essential Widgets** plugin
* Copy folder with `essential-widgets.zip`
* Open the ftp `\wp-content\plugins\`
* Paste the plug-ins folder in the folder
* Go to admin panel => open item "Plugins" => activate **Essential Widgets**
* Go to **Widgets** from Dashboard menu
* Use your desired widgets in your desired widget areas

== Screenshots ==

1. Archives
2. Authors
3. Categories
4. Menus
5. Pages
6. Posts
7. Tags

== Changelog ==

= 3.2.2 (Released: December 03, 2026) =
* Security: Hardened the Tags and Navigation Menu blocks and widgets so they only accept their known count/fallback callbacks, closing a privilege escalation reported by Wordfence
* Compatibility check up to WordPress 7.2

= 3.2.1 (Released: June 18, 2026) =
* Bug Fixed: prefix issue in get_meta_keys function
* Bug Fixed: defined check for plugin version

= 3.2 (Released: June 16, 2026) =
* Bug Fixed: Pages widget no longer triggers a fatal error when adding it from the Widgets screen or Customizer
* Bug Fixed: Settings link on the Plugins page no longer appears on unrelated plugins
* Bug Fixed: Tags widget's custom callback fields were never actually validated before being saved
* Improved: License links now use secure HTTPS
* Code: Removed unused/duplicate admin hook registration code

= 3.1 (Released: May 26, 2026) =
* Bug Fixed: PHP fatal error in Tags block — undefined variable used as callable
* Bug Fixed: Posts widget href attribute missing quotes around URL (invalid HTML)
* Bug Fixed: Scripts now correctly load in the footer across admin and public pages
* Bug Fixed: Deprecated wp-editor block script dependency replaced with wp-block-editor
* Bug Fixed: Several strings were untranslatable due to wrong or missing text domain
* Code: Various code quality improvements (strict comparisons, output escaping, i18n)
* Compatibility check up to version 7.0

= 3.0.1 (Released: January 26, 2026) =
* Bug Fixed: Cross-site Scripting (Reported by Muhammad Yudha - DJ)

= 3.0 (Released: January 15, 2026) =
* Bug Fixed: Mismatched text domain
* Bug Fixed: Missing $domain parameter in function
* Bug Fixed: missing_direct_file_access_protection
* Bug Fixed: Processing form data without nonce verification
* Bug Fixed: WordPress.WP.AlternativeFunctions.strip_tags_strip_tags
* Bug Fixed: WordPress.Security.NonceVerification.Recommended
* Bug Fixed: WordPress.Security.EscapeOutput.OutputNotEscaped
* Bug Fixed: WordPress.Security.ValidatedSanitizedInput.InputNotValidated
* Bug Fixed: WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
* Bug Fixed: WordPress.Security.ValidatedSanitizedInput.MissingUnslash
* Compatibility check up to version 6.9

= 2.3 (Released: November 19, 2025) =
* Bug Fixed: Cross-Site Scripting via the `title` parameter in widget shortcodes (Reported by Mdr https://patchstack.com)

= 2.2.2 (Released: May 13, 2025) =
* Bug Fixed: Translation loading
* Compatibility check up to version 6.8

= 2.2.1 (Released: April 10, 2024) =
* Compatibility check up to version 6.5

= 2.2 (Released: November 15, 2023) =
* Compatibility check up to version 6.4

= 2.1 (Released: November 19, 2022) =
* Compatibility check up to version 6.1

= 2.0 (Released: February 24, 2022) =
* Compatibility check up to version 5.9

= 1.9 (Released: September 15, 2021) =
* Bug Fixed: Security issue on ajax calls (Reported by: Erwan - WPScan)

= 1.8 (Released: August 05, 2021) =
* Added: EW Blocks
* Bug Fixed: More options toggle button issue in Widgets page
* Compatibility check up to version 5.8
* Updated: add_filter hook to 'block_categories_all' since 'block_categories' is deprecated since 5.8

= 1.7.4 (Released: March 07, 2021) =
* Compatibility check up to version 5.7

= 1.7.3 (Released: October 13, 2020) =
* Replaced join with implode as join(): Passing glue string after array is deprecated (Reported by: chrisfurness)

= 1.7.2 (Released: August 19, 2020) =
* Bug Fixed: Issue in add new theme page

= 1.7.1 (Released: May 08, 2020) =
* Added: French translation by Charles GIRARDIN

= 1.7 (Released: March 17, 2020) =
* Compatibility check up to version 5.4

= 1.6 (Released: November 12, 2019) =
* Compatibility check up to version 5.3

= 1.5 (Released: June 04, 2019) =
* Added: Option to turn off Catch Themes and Catch Plugins tabs
* Compatibility check up to version 5.2

= 1.4.1 (Released: April 09, 2019) =
* Updated: Catch Themes and Catch Plugins tabs displaying code

= 1.4 (Released: February 21, 2019) =
* Compatibility check up to version 5.1

= 1.3 (Released: December 12, 2018) =
* Added: Plugin action link
* Added: Catch Themes and Catch Plugins tabs in Add themes and Add plugins page respectively
* Added: Styles for Author/Archive/Categories Widget
* Added: Themes by Catch Themes section under Themes panel in customizer
* Compatibility check up to version 5.0

= 1.2.2 (Released: August 24, 2018) =
* Bug Fixed: Upgrade links to Pro plugin on sidebar (Reported by: katilynn)

= 1.2.1 (Released: August 15, 2018) =
* Bug Fixed: Enqueue widget scripts in customizer

= 1.2 (Released: July 05, 2018) =
* Added: Widget switch button
* Updated: Dashboard

= 1.1 (Released: May 07, 2018) =
* Bug fixed: widget_categories, widget_archives class added
* Compatibility check up to version 4.9.5
* Update: Moved domain from catchthemes.com to catchplugins.com

= 1.0.1 =
* Added: Added span to show count
* Compatibility check up to version 4.9.4
* Enhanced Security: Replaced wp_filter_post_kses with wp_kses_post

= 1.0.0 =
* Initial Release
