
____u8 __memset_chk(____u8 dest,c_int c,usize n,usize dest_n)

{
  code *pcVar1;
  ushort uVar2;
  int iVar3;
  int *piVar4;
  uint uVar5;
  
  if (dest_n < n) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)software_udf(0xfdee,0x287f8);
    (*pcVar1)();
  }
                    /* Unresolved local var: u8 b@[???]
                       Unresolved local var: u8 * d@[DW_OP_reg0(r0)] */
  if (0x20 < n) {
                    /* Unresolved local var: usize begin_aligned@[???]
                       Unresolved local var: usize i@[???] */
    iVar3 = (c & 0xffU) * 0x1010101;
    uVar5 = (uint)(dest + (n - (int)((uint)dest & 0xfffffff0)) + -0x11) >> 4;
    *(int *)(dest + 0xc) = iVar3;
    *(int *)(dest + 8) = iVar3;
    *(int *)(dest + 4) = iVar3;
    *(int *)dest = iVar3;
    piVar4 = (int *)((uint)dest & 0xfffffff0);
    do {
      piVar4[4] = iVar3;
      uVar5 = uVar5 - 1;
      piVar4[5] = iVar3;
      piVar4[6] = iVar3;
      piVar4[7] = iVar3;
      piVar4 = piVar4 + 4;
    } while (uVar5 != 0);
    *(int *)(dest + (n - 4)) = iVar3;
    *(int *)(dest + (n - 8)) = iVar3;
    *(int *)(dest + (n - 0xc)) = iVar3;
    *(int *)(dest + (n - 0x10)) = iVar3;
    return dest;
  }
  if (n == 0) {
    return dest;
  }
  if (n < 5) {
    if (n < 3) {
                    /* Unresolved local var: u8 splatted@[DW_OP_breg1(r1): 0; DW_OP_stack_value] */
      *dest = (u8)c;
                    /* Unresolved local var: u8 splatted@[DW_OP_breg1(r1): 0; DW_OP_stack_value] */
      dest[n - 1] = (u8)c;
      return dest;
    }
                    /* Unresolved local var: u16 splatted@[???] */
    uVar2 = (ushort)(c & 0xffU) | (ushort)((c & 0xffU) << 8);
    *(ushort *)dest = uVar2;
                    /* Unresolved local var: u16 splatted@[DW_OP_reg1(r1)] */
    *(ushort *)(dest + (n - 2)) = uVar2;
    return dest;
  }
  iVar3 = (c & 0xffU) * 0x1010101;
  if (n < 9) {
    *(int *)dest = iVar3;
                    /* Unresolved local var: u32 splatted@[DW_OP_reg1(r1)] */
    *(int *)(dest + (n - 4)) = iVar3;
    return dest;
  }
  if (n < 0x11) {
    *(int *)(dest + 4) = iVar3;
    *(int *)dest = iVar3;
    *(int *)(dest + (n - 4)) = iVar3;
    *(int *)(dest + (n - 8)) = iVar3;
    return dest;
  }
  *(int *)(dest + 0xc) = iVar3;
  *(int *)(dest + 8) = iVar3;
  *(int *)(dest + 4) = iVar3;
  *(int *)dest = iVar3;
  *(int *)(dest + (n - 4)) = iVar3;
  *(int *)(dest + (n - 8)) = iVar3;
  *(int *)(dest + (n - 0xc)) = iVar3;
  *(int *)(dest + (n - 0x10)) = iVar3;
  return dest;
}

