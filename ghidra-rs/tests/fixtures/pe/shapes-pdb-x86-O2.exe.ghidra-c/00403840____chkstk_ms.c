
undefined1 __cdecl ___chkstk_ms(void)

{
  uint in_EAX;
  uint uVar1;
  
  uVar1 = in_EAX;
  if (0xfff < in_EAX) {
    do {
      uVar1 = uVar1 - 0x1000;
    } while (0x1000 < uVar1);
  }
  return (char)in_EAX;
}

