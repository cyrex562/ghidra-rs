
char * strerror(int e)

{
  ulong uVar1;
  char *pcVar2;
  long in_r12;
  long in_r13;
  
  uVar1 = (ulong)e;
  if (0x83 < (uint)e) {
    uVar1 = 0;
  }
  pcVar2 = (char *)FUN_010169ac(in_r12 + -0x1642e +
                                (ulong)*(ushort *)(in_r12 + -0x1642e + (uVar1 & 0xffffffff) * 2) +
                                0x108,*(undefined8 *)(*(long *)(in_r13 + -0x7030) + 0x28));
  return pcVar2;
}

