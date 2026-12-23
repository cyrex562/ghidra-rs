
/* WARNING: This is an inlined function */

undefined1 __cdecl ___chkstk_ms(void)

{
  ulonglong in_RAX;
  ulonglong uVar1;
  
  uVar1 = in_RAX;
  if (0xfff < in_RAX) {
    do {
      uVar1 = uVar1 - 0x1000;
    } while (0x1000 < uVar1);
  }
  return (char)in_RAX;
}

