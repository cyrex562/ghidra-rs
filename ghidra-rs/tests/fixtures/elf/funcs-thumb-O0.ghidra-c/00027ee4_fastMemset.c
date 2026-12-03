
____u8 fastMemset(____u8 dest,c_int c,usize len)

{
  ushort uVar1;
  int iVar2;
  int *piVar3;
  uint uVar4;
  
                    /* Unresolved local var: u8 b@[DW_OP_breg1(r1): 0; DW_OP_stack_value]
                       Unresolved local var: u8 * d@[DW_OP_reg0(r0)] */
  if (0x20 < len) {
                    /* Unresolved local var: usize begin_aligned@[???]
                       Unresolved local var: usize i@[???] */
    iVar2 = (c & 0xffU) * 0x1010101;
    uVar4 = (uint)(dest + (len - (int)((uint)dest & 0xfffffff0)) + -0x11) >> 4;
    *(int *)(dest + 0xc) = iVar2;
    *(int *)(dest + 8) = iVar2;
    *(int *)(dest + 4) = iVar2;
    *(int *)dest = iVar2;
    piVar3 = (int *)((uint)dest & 0xfffffff0);
    do {
      piVar3[4] = iVar2;
      uVar4 = uVar4 - 1;
      piVar3[5] = iVar2;
      piVar3[6] = iVar2;
      piVar3[7] = iVar2;
      piVar3 = piVar3 + 4;
    } while (uVar4 != 0);
    *(int *)(dest + (len - 4)) = iVar2;
    *(int *)(dest + (len - 8)) = iVar2;
    *(int *)(dest + (len - 0xc)) = iVar2;
    *(int *)(dest + (len - 0x10)) = iVar2;
    return dest;
  }
  if (len == 0) {
    return dest;
  }
  if (len < 5) {
    if (len < 3) {
                    /* Unresolved local var: u8 splatted@[DW_OP_breg1(r1): 0; DW_OP_stack_value] */
      *dest = (u8)c;
                    /* Unresolved local var: u8 splatted@[DW_OP_breg1(r1): 0; DW_OP_stack_value] */
      dest[len - 1] = (u8)c;
      return dest;
    }
                    /* Unresolved local var: u16 splatted@[???] */
    uVar1 = (ushort)(c & 0xffU) | (ushort)((c & 0xffU) << 8);
    *(ushort *)dest = uVar1;
                    /* Unresolved local var: u16 splatted@[DW_OP_reg1(r1)] */
    *(ushort *)(dest + (len - 2)) = uVar1;
    return dest;
  }
  iVar2 = (c & 0xffU) * 0x1010101;
  if (len < 9) {
    *(int *)dest = iVar2;
                    /* Unresolved local var: u32 splatted@[DW_OP_reg1(r1)] */
    *(int *)(dest + (len - 4)) = iVar2;
    return dest;
  }
  if (len < 0x11) {
    *(int *)(dest + 4) = iVar2;
    *(int *)dest = iVar2;
    *(int *)(dest + (len - 4)) = iVar2;
    *(int *)(dest + (len - 8)) = iVar2;
    return dest;
  }
  *(int *)(dest + 0xc) = iVar2;
  *(int *)(dest + 8) = iVar2;
  *(int *)(dest + 4) = iVar2;
  *(int *)dest = iVar2;
  *(int *)(dest + (len - 4)) = iVar2;
  *(int *)(dest + (len - 8)) = iVar2;
  *(int *)(dest + (len - 0xc)) = iVar2;
  *(int *)(dest + (len - 0x10)) = iVar2;
  return dest;
}

