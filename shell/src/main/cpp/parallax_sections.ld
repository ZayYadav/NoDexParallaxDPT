/*
 * Runtime decryption replaces the .bitcode pages with an anonymous private
 * mapping. Keep the section on its own 16 KiB pages so the replacement can
 * never remove execute permission from adjacent .text or .plt code. 16 KiB is
 * also a multiple of the legacy Android 4 KiB page size.
 */
SECTIONS
{
  .bitcode ALIGN(0x4000) :
  {
    /* Symbol addresses work even when Android loads this .so directly from APK. */
    PROVIDE_HIDDEN(__parallax_bitcode_start = .);
    KEEP(*(.bitcode))
    KEEP(*(.bitcode.*))
    . = ALIGN(0x4000);
    PROVIDE_HIDDEN(__parallax_bitcode_end = .);
  }
}
INSERT AFTER .text;
