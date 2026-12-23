
/* WARNING: Unable to track spacebase fully for stack */

undefined1 __cdecl zig_probe_stack(void)

{
  uint in_EAX;
  uint uVar1;
  undefined1 uStack00000004;
  
  uVar1 = in_EAX;
  if (0xfff < in_EAX) {
    do {
      uVar1 = uVar1 - 0x1000;
    } while (0x1000 < uVar1);
  }
  *(undefined4 *)(&uStack00000004 + -uVar1) = *(undefined4 *)(&uStack00000004 + -uVar1);
  return (char)in_EAX;
}

