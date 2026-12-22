
char * _strerror(int e)

{
  ulong uVar1;
  char *pcVar2;
  long in_r13;
  
                    /* local function entry for global function strerror at {@address 01016978} */
  uVar1 = (ulong)e;
                    /* Unresolved local var: char * s@[???] */
  if (0x83 < (uint)e) {
    uVar1 = 0;
  }
  pcVar2 = ___lctrans((char *)((ulong)*(ushort *)((uVar1 & 0xffffffff) * 2 + 0xff84f2) + 0xff85fa),
                      *(__locale_map **)(*(long *)(in_r13 + -0x7030) + 0x28));
  return pcVar2;
}

