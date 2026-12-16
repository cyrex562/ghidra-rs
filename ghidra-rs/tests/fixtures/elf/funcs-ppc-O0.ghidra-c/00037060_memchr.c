
__anyopaque memchr(anyopaque *ptr,c_int value,usize len)

{
  undefined4 in_register_00000028;
  int iVar1;
  byte *pbVar2;
  longlong lVar3;
  
                    /* Unresolved local var: u8 b@[???]
                       Unresolved local var: u8 * bytes@[???] */
  lVar3 = CONCAT44(in_register_00000028,len);
  if (len != 0) {
                    /* Unresolved local var: usize i@[???] */
    pbVar2 = ptr + -1;
    iVar1 = 0;
    do {
      pbVar2 = pbVar2 + 1;
      if ((uint)*pbVar2 == (value & 0xffU)) {
        return ptr + iVar1;
      }
      iVar1 = iVar1 + 1;
      lVar3 = lVar3 + -1;
    } while (lVar3 != 0);
  }
  return (__anyopaque)0x0;
}

