
____u8 fastMemset(____u8 dest,c_int c,usize len)

{
  uint uVar1;
  u8 uVar2;
  uint *puVar3;
  uint *puVar4;
  
                    /* Unresolved local var: u8 b@[DW_OP_breg5(a1): 0; DW_OP_stack_value]
                       Unresolved local var: u8 * d@[DW_OP_reg4(a0)] */
  if (8 < len) {
                    /* Unresolved local var: usize i@[???]
                       Unresolved local var: usize begin_aligned@[???]
                       Unresolved local var: u32 splatted@[???] */
    uVar1 = c << 0x18 | (c & 0xffU) << 0x10 | c & 0xffU | (c & 0xffU) << 8;
    *(uint *)dest = uVar1;
    puVar3 = (uint *)(((uint)dest & 0xfffffffc) + 4);
    puVar4 = (uint *)((int)puVar3 +
                     ((uint)(dest + (len - ((uint)dest & 0xfffffffc)) + -5) & 0xfffffffc));
    do {
                    /* Unresolved local var: u32 splatted@[DW_OP_reg2(v0)] */
      *puVar3 = uVar1;
      puVar3 = puVar3 + 1;
    } while (puVar3 != puVar4);
                    /* Unresolved local var: u32 splatted@[DW_OP_reg2(v0)] */
    *(uint *)(dest + (len - 4)) = uVar1;
    return dest;
  }
  if (len != 0) {
    uVar2 = (u8)c;
    if (2 < len) {
      if (len < 5) {
                    /* Unresolved local var: u16 splatted@[DW_OP_reg5(a1)] */
        *dest = uVar2;
        dest[1] = uVar2;
                    /* Unresolved local var: u16 splatted@[DW_OP_reg5(a1)] */
        dest[len - 1] = uVar2;
        dest[len - 2] = uVar2;
        return dest;
      }
                    /* Unresolved local var: u32 splatted@[???] */
      uVar1 = c << 0x18 | (c & 0xffU) << 0x10 | c & 0xffU | (c & 0xffU) << 8;
      *(uint *)dest = uVar1;
                    /* Unresolved local var: u32 splatted@[DW_OP_reg1(at)] */
      *(uint *)(dest + (len - 4)) = uVar1;
      return dest;
    }
                    /* Unresolved local var: u8 splatted@[DW_OP_breg5(a1): 0; DW_OP_stack_value] */
    *dest = uVar2;
                    /* Unresolved local var: u8 splatted@[DW_OP_breg5(a1): 0; DW_OP_stack_value] */
    dest[len - 1] = uVar2;
  }
  return dest;
}

