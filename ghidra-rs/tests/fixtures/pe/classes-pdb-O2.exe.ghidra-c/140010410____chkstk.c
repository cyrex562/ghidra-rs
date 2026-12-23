
char __cdecl ___chkstk(void)

{
  ulonglong in_RAX;
  undefined1 *puVar1;
  undefined8 unaff_retaddr;
  undefined1 local_res8 [32];
  
  puVar1 = local_res8;
  if (0xfff < in_RAX) {
    do {
      puVar1 = puVar1 + -0x1000;
      in_RAX = in_RAX - 0x1000;
    } while (0x1000 < in_RAX);
  }
  *(undefined8 *)(((longlong)puVar1 - in_RAX) + -8) = unaff_retaddr;
  return -((char)((longlong)puVar1 - in_RAX) + -8);
}

