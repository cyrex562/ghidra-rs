
____align_8__u8 calloc(usize elems,usize len)

{
  ____u8 puVar1;
  int *piVar2;
  ____u8 puVar3;
  ulonglong uVar4;
  
                    /* Unresolved local var: usize n@[???]
                       Unresolved local var: u8 * base@[???] */
  if ((ulonglong)elems * (ulonglong)len >> 0x20 == 0) {
    uVar4 = (longlong)(int)elems * (longlong)(int)len;
                    /* Unresolved local var: u32 size@[DW_OP_reg30(r30)]
                       Unresolved local var: u8 * ptr@[???]
                       Unresolved local var: u8 * base@[???] */
    puVar1 = alloc((int)uVar4 + 8,8);
    if (puVar1 != (____u8)0x0) {
                    /* Unresolved local var: c.malloc.Header * header@[???] */
      *(int *)puVar1 = (int)((uVar4 & 0xffffffff) >> 0x1b);
      *(uint *)(puVar1 + 4) = (uint)((uVar4 & 0xffffffff) << 5) | 3;
      if ((uVar4 & 0xffffffff) == 0) {
        return puVar1 + 8;
      }
      puVar3 = puVar1 + 7;
      do {
        puVar3 = puVar3 + 1;
        *puVar3 = 0;
        uVar4 = uVar4 - 1;
      } while (uVar4 != 0);
      return puVar1 + 8;
    }
  }
  piVar2 = __errno_location();
  *piVar2 = 0xc;
  return (____align_8__u8)0x0;
}

