
____u8 memcpyFast(____u8 dest,____const_u8 src,usize len)

{
  u8 uVar1;
  u8 uVar2;
  undefined4 uVar3;
  uint uVar4;
  int iVar5;
  undefined4 uVar6;
  ____const_u8 puVar7;
  undefined4 uVar8;
  ____u8 puVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  
  if (len < 0x10) {
    if (3 < len) {
                    /* Unresolved local var: usize a@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???] */
      iVar5 = len - 4;
      uVar4 = len >> 1 & 4;
                    /* Unresolved local var: u32 * d@[DW_OP_reg0(r0)]
                       Unresolved local var: u32 * s@[???]
                       Unresolved local var: usize i@[???] */
                    /* Unresolved local var: u32 * d@[DW_OP_breg0(r0): 0; DW_OP_breg3(r3): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: u32 * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar8 = *(undefined4 *)(src + iVar5);
                    /* Unresolved local var: u32 * d@[DW_OP_breg0(r0): 0; DW_OP_breg2(r2): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: u32 * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar6 = *(undefined4 *)(src + uVar4);
                    /* Unresolved local var: u32 * d@[DW_OP_breg0(r0): 0; DW_OP_breg5(r5): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: u32 * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar3 = *(undefined4 *)(src + (iVar5 - uVar4));
      *(undefined4 *)dest = *(undefined4 *)src;
      *(undefined4 *)(dest + uVar4) = uVar6;
      *(undefined4 *)(dest + (iVar5 - uVar4)) = uVar3;
      *(undefined4 *)(dest + iVar5) = uVar8;
      return dest;
    }
    if (len != 0) {
      uVar1 = src[len >> 1];
      uVar2 = src[len - 1];
      *dest = *src;
      dest[len >> 1] = uVar1;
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
      iVar5 = 8 - ((uint)src & 7);
      uVar10 = *(undefined8 *)(src + 8);
      puVar7 = src + iVar5;
      *(undefined8 *)dest = *(undefined8 *)src;
      *(undefined8 *)(dest + 8) = uVar10;
      puVar9 = dest + iVar5;
                    /* Unresolved local var: usize loop_count@[???] */
      uVar4 = len - iVar5 >> 4;
      do {
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[???]
                       Unresolved local var: @Vector(16, u8)[16] s@[???] */
        uVar10 = *(undefined8 *)puVar7;
        uVar11 = *(undefined8 *)(puVar7 + 8);
        puVar7 = puVar7 + 0x10;
        uVar4 = uVar4 - 1;
        *(undefined8 *)puVar9 = uVar10;
        *(undefined8 *)(puVar9 + 8) = uVar11;
        puVar9 = puVar9 + 0x10;
      } while (uVar4 != 0);
                    /* Unresolved local var: @Vector(16, u8)[16] * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar10 = *(undefined8 *)(src + (len - 0x10) + 8);
      *(undefined8 *)(dest + (len - 0x10)) = *(undefined8 *)(src + (len - 0x10));
      *(undefined8 *)(dest + (len - 0x10) + 8) = uVar10;
      return dest;
    }
                    /* Unresolved local var: usize a@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???] */
    iVar5 = len - 0x10;
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[???]
                       Unresolved local var: @Vector(16, u8)[16] * s@[???]
                       Unresolved local var: usize i@[???] */
    uVar4 = len >> 1 & 0x10;
    uVar10 = *(undefined8 *)(src + 8);
                    /* Unresolved local var: @Vector(16, u8)[16] * s@[???]
                       Unresolved local var: usize i@[???] */
    uVar12 = *(undefined8 *)(src + uVar4);
    uVar13 = *(undefined8 *)(src + uVar4 + 8);
    *(undefined8 *)dest = *(undefined8 *)src;
    *(undefined8 *)(dest + 8) = uVar10;
                    /* Unresolved local var: @Vector(16, u8)[16] * s@[???]
                       Unresolved local var: usize i@[???] */
    uVar10 = *(undefined8 *)(src + (iVar5 - uVar4));
    uVar11 = *(undefined8 *)(src + (iVar5 - uVar4) + 8);
    *(undefined8 *)(dest + uVar4) = uVar12;
    *(undefined8 *)(dest + uVar4 + 8) = uVar13;
                    /* Unresolved local var: @Vector(16, u8)[16] * s@[DW_OP_reg4(r4)]
                       Unresolved local var: usize i@[???] */
    uVar12 = *(undefined8 *)(src + iVar5);
    uVar13 = *(undefined8 *)(src + iVar5 + 8);
    *(undefined8 *)(dest + (iVar5 - uVar4)) = uVar10;
    *(undefined8 *)(dest + (iVar5 - uVar4) + 8) = uVar11;
    *(undefined8 *)(dest + iVar5) = uVar12;
    *(undefined8 *)(dest + iVar5 + 8) = uVar13;
  }
  return dest;
}

