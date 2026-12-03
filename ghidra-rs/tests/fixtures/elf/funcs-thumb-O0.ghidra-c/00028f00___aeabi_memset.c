
void __aeabi_memset(u8 *dest,usize n,i32 c)

{
  ushort uVar1;
  uint uVar2;
  int iVar3;
  int *piVar4;
  
                    /* Unresolved local var: u8 b@[DW_OP_breg2(r2): 0; DW_OP_stack_value]
                       Unresolved local var: u8 * d@[DW_OP_reg0(r0)] */
  if (0x20 < n) {
                    /* Unresolved local var: usize i@[???]
                       Unresolved local var: usize begin_aligned@[???] */
    iVar3 = (c & 0xffU) * 0x1010101;
    *(int *)(dest + 0xc) = iVar3;
    *(int *)(dest + 8) = iVar3;
    *(int *)(dest + 4) = iVar3;
    *(int *)dest = iVar3;
    uVar2 = (uint)(dest + (n - (int)((uint)dest & 0xfffffff0)) + -0x11) >> 4;
    piVar4 = (int *)((uint)dest & 0xfffffff0);
    do {
      piVar4[4] = iVar3;
      uVar2 = uVar2 - 1;
      piVar4[5] = iVar3;
      piVar4[6] = iVar3;
      piVar4[7] = iVar3;
      piVar4 = piVar4 + 4;
    } while (uVar2 != 0);
    *(int *)(dest + (n - 4)) = iVar3;
    *(int *)(dest + (n - 8)) = iVar3;
    *(int *)(dest + (n - 0xc)) = iVar3;
    *(int *)(dest + (n - 0x10)) = iVar3;
    return;
  }
  if (n == 0) {
    return;
  }
  if (n < 5) {
    if (n < 3) {
                    /* Unresolved local var: u8 splatted@[DW_OP_breg2(r2): 0; DW_OP_stack_value] */
      *dest = (u8)c;
                    /* Unresolved local var: u8 splatted@[DW_OP_breg2(r2): 0; DW_OP_stack_value] */
      dest[n - 1] = (u8)c;
      return;
    }
                    /* Unresolved local var: u16 splatted@[???] */
    uVar1 = (ushort)(c & 0xffU) | (ushort)((c & 0xffU) << 8);
    *(ushort *)dest = uVar1;
                    /* Unresolved local var: u16 splatted@[DW_OP_reg2(r2)] */
    *(ushort *)(dest + (n - 2)) = uVar1;
    return;
  }
  iVar3 = (c & 0xffU) * 0x1010101;
  if (n < 9) {
    *(int *)dest = iVar3;
                    /* Unresolved local var: u32 splatted@[DW_OP_reg2(r2)] */
    *(int *)(dest + (n - 4)) = iVar3;
    return;
  }
  if (n < 0x11) {
    *(int *)(dest + 4) = iVar3;
    *(int *)dest = iVar3;
    *(int *)(dest + (n - 4)) = iVar3;
    *(int *)(dest + (n - 8)) = iVar3;
    return;
  }
  *(int *)(dest + 0xc) = iVar3;
  *(int *)(dest + 8) = iVar3;
  *(int *)(dest + 4) = iVar3;
  *(int *)dest = iVar3;
  *(int *)(dest + (n - 4)) = iVar3;
  *(int *)(dest + (n - 8)) = iVar3;
  *(int *)(dest + (n - 0xc)) = iVar3;
  *(int *)(dest + (n - 0x10)) = iVar3;
  return;
}

