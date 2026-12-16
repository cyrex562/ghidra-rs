
__anyopaque memrchr(anyopaque *ptr,c_int value,usize len)

{
  byte *pbVar1;
  usize uVar2;
  anyopaque *paVar3;
  int iVar4;
  
                    /* Unresolved local var: u8 * bytes@[???] */
                    /* Unresolved local var: usize i@[???] */
  paVar3 = ptr + len;
  iVar4 = len + 1;
  do {
    uVar2 = len;
    iVar4 = iVar4 + -1;
    if (iVar4 == 0) {
      return (__anyopaque)0x0;
    }
    pbVar1 = paVar3 + -1;
    paVar3 = paVar3 + -1;
    len = uVar2 - 1;
  } while ((uint)*pbVar1 != (value & 0xffU));
  return ptr + (uVar2 - 1);
}

