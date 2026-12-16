
____u8 fastMemset(____u8 dest,c_int c,usize len)

{
  int iVar1;
  short sVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
                    /* Unresolved local var: u8 b@[???]
                       Unresolved local var: u8 * d@[DW_OP_reg3(r3)] */
  if (len < 9) {
    if (len != 0) {
      if (len < 3) {
                    /* Unresolved local var: u8 splatted@[DW_OP_breg4(r4): 0; DW_OP_stack_value] */
        *dest = (u8)c;
                    /* Unresolved local var: u8 splatted@[DW_OP_breg4(r4): 0; DW_OP_stack_value] */
        dest[len - 1] = (u8)c;
        return dest;
      }
      if (len < 5) {
                    /* Unresolved local var: u16 splatted@[???] */
        sVar2 = (short)(c & 0xffU) * 0x101;
        *(short *)dest = sVar2;
                    /* Unresolved local var: u16 splatted@[DW_OP_reg4(r4)] */
        *(short *)(dest + (len - 2)) = sVar2;
        return dest;
      }
                    /* Unresolved local var: u32 splatted@[???] */
      iVar1 = (c & 0xffU) * 0x1010101;
      *(int *)dest = iVar1;
                    /* Unresolved local var: u32 splatted@[DW_OP_reg4(r4)] */
      *(int *)(dest + (len - 4)) = iVar1;
      return dest;
    }
  }
  else {
                    /* Unresolved local var: usize i@[???]
                       Unresolved local var: u32 splatted@[???] */
    uVar3 = ZEXT48(dest) & 0xfffffffc;
    iVar1 = (c & 0xffU) * 0x1010101;
    *(int *)dest = iVar1;
    uVar4 = (((ZEXT48(dest) + (ulonglong)len) - uVar3) - 5 & 0xffffffff) >> 2;
    do {
                    /* Unresolved local var: u32 splatted@[DW_OP_reg5(r5)] */
      uVar3 = uVar3 + 4;
      *(int *)uVar3 = iVar1;
      uVar4 = uVar4 - 1;
    } while (uVar4 != 0);
                    /* Unresolved local var: u32 splatted@[DW_OP_reg5(r5)] */
    *(int *)((int)(ZEXT48(dest) + (ulonglong)len) + -4) = iVar1;
  }
  return dest;
}

