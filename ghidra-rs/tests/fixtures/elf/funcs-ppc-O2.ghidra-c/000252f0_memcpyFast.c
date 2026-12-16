
____u8 memcpyFast(____u8 dest,____const_u8 src,usize len)

{
  u8 uVar1;
  undefined4 uVar2;
  undefined4 *puVar3;
  longlong lVar4;
  uint uVar5;
  ulonglong uVar6;
  
  if (len < 0x10) {
    if (len < 4) {
      if (len != 0) {
        *dest = *src;
        uVar1 = src[len - 1];
        dest[len >> 1] = src[len >> 1];
        dest[len - 1] = uVar1;
      }
      return dest;
    }
                    /* Unresolved local var: usize a@[DW_OP_breg5(r5): 0; DW_OP_lit8; DW_OP_and;
                       DW_OP_stack_value]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize * d@[???]
                       Unresolved local var: usize * s@[???]
                       Unresolved local var: usize i@[???] */
    uVar5 = len >> 1 & 4;
                    /* Unresolved local var: usize * d@[???]
                       Unresolved local var: usize * s@[???]
                       Unresolved local var: usize i@[???] */
    uVar2 = *(undefined4 *)(src + uVar5);
    *(undefined4 *)dest = *(undefined4 *)src;
    *(undefined4 *)(dest + uVar5) = uVar2;
                    /* Unresolved local var: usize * s@[???]
                       Unresolved local var: usize i@[???] */
                    /* Unresolved local var: usize * s@[DW_OP_breg4(r4): 0; DW_OP_plus_uconst:
                       4294967292; DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
    uVar2 = *(undefined4 *)(src + (len - 4));
    *(undefined4 *)(dest + (len - uVar5) + -4) = *(undefined4 *)(src + (len - uVar5) + -4);
  }
  else {
                    /* Unresolved local var: usize n@[???]
                       Unresolved local var: u8 * d@[???]
                       Unresolved local var: u8 * s@[???]
                       Unresolved local var: usize offset@[???]
                       Unresolved local var: usize * d@[DW_OP_reg3(r3)]
                       Unresolved local var: usize * s@[DW_OP_reg4(r4)]
                       Unresolved local var: usize i@[???] */
                    /* Unresolved local var: usize loop_count@[???] */
    puVar3 = (undefined4 *)((uint)src & 0xfffffffc);
    *(undefined4 *)dest = *(undefined4 *)src;
    uVar6 = (((ZEXT48(src) & 3) + (ulonglong)len) - 4 & 0xffffffff) >> 2;
    lVar4 = ZEXT48(dest) - (ZEXT48(src) & 3);
    do {
      puVar3 = puVar3 + 1;
                    /* Unresolved local var: usize s@[???] */
      lVar4 = lVar4 + 4;
      *(undefined4 *)lVar4 = *puVar3;
      uVar6 = uVar6 - 1;
    } while (uVar6 != 0);
                    /* Unresolved local var: usize * s@[???]
                       Unresolved local var: usize i@[???] */
    uVar2 = *(undefined4 *)(src + (len - 4));
  }
  *(undefined4 *)(dest + (len - 4)) = uVar2;
  return dest;
}

