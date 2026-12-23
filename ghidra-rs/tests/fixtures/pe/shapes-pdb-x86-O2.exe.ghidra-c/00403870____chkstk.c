
/* WARNING: Unable to track spacebase fully for stack */

char __cdecl ___chkstk(void)

{
  uint in_EAX;
  undefined1 *puVar1;
  undefined4 unaff_retaddr;
  undefined1 uStack00000004;
  
  puVar1 = &uStack00000004;
  if (0xfff < in_EAX) {
    do {
      puVar1 = puVar1 + -0x1000;
      in_EAX = in_EAX - 0x1000;
    } while (0x1000 < in_EAX);
  }
  *(undefined4 *)(((int)puVar1 - in_EAX) + -4) = unaff_retaddr;
  return -((char)((int)puVar1 - in_EAX) + -4);
}

