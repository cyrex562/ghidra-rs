
____u8 fastMemset(____u8 dest,c_int c,usize len)

{
  int iVar1;
  ushort uVar2;
  ulong uVar3;
  long lVar4;
  ulong uVar5;
  long *plVar6;
  long lVar7;
  
                    /* Unresolved local var: u8 b@[DW_OP_breg1(x1): 0; DW_OP_stack_value]
                       Unresolved local var: u8 * d@[DW_OP_reg0(x0)] */
  uVar3 = (ulong)(uint)c;
  if (0x20 < len) {
                    /* Unresolved local var: usize begin_aligned@[???]
                       Unresolved local var: usize i@[???] */
    lVar7 = (uVar3 & 0xff) * 0x101010101010101;
    lVar4 = (uVar3 & 0xff) * 0x101010101010101;
    uVar5 = (ulong)(dest + (len - (long)((ulong)dest & 0xfffffffffffffff0)) + -0x11) >> 4;
    *(long *)dest = lVar7;
    *(long *)(dest + 8) = lVar7;
    plVar6 = (long *)((ulong)dest & 0xfffffffffffffff0);
    do {
      uVar5 = uVar5 - 1;
      plVar6[2] = lVar4;
      plVar6[3] = lVar4;
      plVar6 = plVar6 + 2;
    } while (uVar5 != 0);
    lVar4 = (uVar3 & 0xff) * 0x101010101010101;
    *(long *)(dest + (len - 0x10)) = lVar4;
    *(long *)(dest + (len - 8)) = lVar4;
    return dest;
  }
  if (len != 0) {
    if (4 < len) {
      if (len < 9) {
                    /* Unresolved local var: u32 splatted@[???] */
        iVar1 = (c & 0xffU) * 0x1010101;
        *(int *)dest = iVar1;
                    /* Unresolved local var: u32 splatted@[DW_OP_reg8(x8)] */
        *(int *)(dest + (len - 4)) = iVar1;
        return dest;
      }
      if (len < 0x11) {
                    /* Unresolved local var: u64 splatted@[???] */
        lVar4 = (ulong)(c & 0xff) * 0x101010101010101;
        *(long *)dest = lVar4;
                    /* Unresolved local var: u64 splatted@[DW_OP_reg8(x8)] */
        *(long *)(dest + (len - 8)) = lVar4;
        return dest;
      }
      lVar4 = (uVar3 & 0xff) * 0x101010101010101;
      *(long *)dest = lVar4;
      *(long *)(dest + 8) = lVar4;
      *(long *)(dest + (len - 0x10)) = lVar4;
      *(long *)(dest + (len - 8)) = lVar4;
      return dest;
    }
    if (2 < len) {
                    /* Unresolved local var: u16 splatted@[???] */
      uVar2 = (ushort)c & 0xff | (ushort)((c & 0xffU) << 8);
      *(ushort *)dest = uVar2;
                    /* Unresolved local var: u16 splatted@[DW_OP_reg1(x1)] */
      *(ushort *)(dest + (len - 2)) = uVar2;
      return dest;
    }
                    /* Unresolved local var: u8 splatted@[DW_OP_breg1(x1): 0; DW_OP_stack_value] */
    *dest = (u8)c;
                    /* Unresolved local var: u8 splatted@[DW_OP_breg1(x1): 0; DW_OP_stack_value] */
    dest[len - 1] = (u8)c;
  }
  return dest;
}

