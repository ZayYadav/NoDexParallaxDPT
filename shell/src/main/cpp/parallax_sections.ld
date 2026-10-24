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
    *(.bitcode)
    *(.bitcode.*)
    . = ALIGN(0x4000);
  }
}
INSERT AFTER .text;
