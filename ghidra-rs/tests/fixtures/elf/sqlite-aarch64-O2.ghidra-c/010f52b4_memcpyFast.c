
____u8 memcpyFast(____u8 dest,____const_u8 src,usize len)

{
  undefined4 uVar1;
  u8 uVar2;
  ulong uVar3;
  ____u8 puVar4;
  long lVar5;
  ____const_u8 puVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  
  if (len < 0x10) {
    if (3 < len) {
                    /* Unresolved local var: usize a@[DW_OP_breg2(x2): 0; DW_OP_lit8; DW_OP_and;
                       DW_OP_stack_value]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???] */
      lVar5 = len - 4;
      uVar3 = len >> 1 & 4;
      *(undefined4 *)dest = *(undefined4 *)src;
                    /* Unresolved local var: u32 * d@[DW_OP_breg0(x0): 0; DW_OP_breg8(x8): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: u32 * s@[DW_OP_breg1(x1): 0; DW_OP_breg8(x8): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
      *(undefined4 *)(dest + uVar3) = *(undefined4 *)(src + uVar3);
                    /* Unresolved local var: u32 * d@[DW_OP_breg0(x0): 0; DW_OP_breg9(x9): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: u32 * s@[DW_OP_breg1(x1): 0; DW_OP_breg9(x9): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
                    /* Unresolved local var: u32 * d@[???]
                       Unresolved local var: usize i@[???] */
      uVar1 = *(undefined4 *)(src + lVar5);
      *(undefined4 *)(dest + (lVar5 - uVar3)) = *(undefined4 *)(src + (lVar5 - uVar3));
      *(undefined4 *)(dest + lVar5) = uVar1;
      return dest;
    }
    if (len != 0) {
      uVar2 = src[len - 1];
      *dest = *src;
      dest[len >> 1] = src[len >> 1];
      dest[len - 1] = uVar2;
      return dest;
    }
  }
  else {
                    /* Unresolved local var: usize p@[???] */
    if (0x3f < len) {
                    /* Unresolved local var: usize alignment_offset@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: u8 * d@[???]
                       Unresolved local var: u8 * s@[???]
                       Unresolved local var: usize offset@[???] */
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[???]
                       Unresolved local var: @Vector(16, u8)[16] * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar7 = *(undefined8 *)src;
      lVar5 = 0x10 - ((ulong)src & 0xf);
      uVar3 = len - lVar5 >> 4;
      *(undefined8 *)(dest + 8) = *(undefined8 *)(src + 8);
      *(undefined8 *)dest = uVar7;
      puVar4 = dest + lVar5;
      puVar6 = src + lVar5;
      do {
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[???]
                       Unresolved local var: @Vector(16, u8)[16] s@[???] */
        uVar7 = *(undefined8 *)puVar6;
        uVar3 = uVar3 - 1;
        *(undefined8 *)(puVar4 + 8) = *(undefined8 *)(puVar6 + 8);
        *(undefined8 *)puVar4 = uVar7;
        puVar4 = puVar4 + 0x10;
        puVar6 = puVar6 + 0x10;
      } while (uVar3 != 0);
                    /* Unresolved local var: @Vector(16, u8)[16] * s@[DW_OP_breg1(x1): 0;
                       DW_OP_breg8(x8): 0; DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: @Vector(16, u8)[16] * d@[DW_OP_breg0(x0): 0;
                       DW_OP_breg8(x8): 0; DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
      uVar7 = *(undefined8 *)(src + (len - 0x10));
      *(undefined8 *)(dest + (len - 0x10) + 8) = *(undefined8 *)(src + (len - 0x10) + 8);
      *(undefined8 *)(dest + (len - 0x10)) = uVar7;
      return dest;
    }
                    /* Unresolved local var: usize a@[DW_OP_breg2(x2): 0; DW_OP_constu: 32;
                       DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???] */
    uVar7 = *(undefined8 *)src;
    lVar5 = len - 0x10;
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[???]
                       Unresolved local var: usize i@[???] */
    uVar9 = *(undefined8 *)(src + lVar5 + 8);
    uVar8 = *(undefined8 *)(src + lVar5);
    uVar3 = len >> 1 & 0x10;
    *(undefined8 *)(dest + 8) = *(undefined8 *)(src + 8);
    *(undefined8 *)dest = uVar7;
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[DW_OP_breg0(x0): 0;
                       DW_OP_breg8(x8): 0; DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: @Vector(16, u8)[16] * s@[DW_OP_breg1(x1): 0;
                       DW_OP_breg8(x8): 0; DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
    uVar7 = *(undefined8 *)(src + uVar3);
    *(undefined8 *)(dest + uVar3 + 8) = *(undefined8 *)(src + uVar3 + 8);
    *(undefined8 *)(dest + uVar3) = uVar7;
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[DW_OP_breg0(x0): 0;
                       DW_OP_breg10(x10): 0; DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: @Vector(16, u8)[16] * s@[DW_OP_breg1(x1): 0;
                       DW_OP_breg10(x10): 0; DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
    uVar7 = *(undefined8 *)(src + (lVar5 - uVar3));
    *(undefined8 *)(dest + (lVar5 - uVar3) + 8) = *(undefined8 *)(src + (lVar5 - uVar3) + 8);
    *(undefined8 *)(dest + (lVar5 - uVar3)) = uVar7;
    *(undefined8 *)(dest + lVar5 + 8) = uVar9;
    *(undefined8 *)(dest + lVar5) = uVar8;
  }
  return dest;
}

