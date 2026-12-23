
____u8 memcpyFast(____u8 dest,____const_u8 src,usize len)

{
  u8 uVar1;
  undefined4 uVar2;
  ulong uVar3;
  long lVar4;
  ulong uVar5;
  ulong uVar6;
  long lVar7;
  ____u8 puVar8;
  long lVar9;
  ____u8 puVar10;
  ____u8 puVar11;
  ____const_u8 puVar12;
  ____u8 puVar13;
  ____u8 puVar14;
  ____u8 puVar15;
  ____u8 puVar16;
  ____u8 puVar17;
  undefined8 uVar18;
  
  if (len < 0x10) {
    if (3 < len) {
                    /* Unresolved local var: usize a@[DW_OP_breg5(r5): 0; DW_OP_lit8; DW_OP_and;
                       DW_OP_stack_value]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: u32 * d@[???]
                       Unresolved local var: u32 * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar3 = (len & 0xffffffff) >> 1 & 4;
      *(undefined4 *)dest = *(undefined4 *)src;
                    /* Unresolved local var: u32 * d@[DW_OP_breg3(r3): 0; DW_OP_breg6(r6): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: u32 * s@[DW_OP_breg4(r4): 0; DW_OP_breg6(r6): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
      *(undefined4 *)(dest + uVar3) = *(undefined4 *)(src + uVar3);
                    /* Unresolved local var: u32 * d@[DW_OP_breg7(r7): -4; DW_OP_stack_value]
                       Unresolved local var: u32 * s@[???]
                       Unresolved local var: usize i@[???] */
                    /* Unresolved local var: u32 * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar2 = *(undefined4 *)(src + (len - 4));
      *(undefined4 *)(dest + (len - uVar3) + -4) = *(undefined4 *)(src + (len - uVar3) + -4);
      *(undefined4 *)(dest + (len - 4)) = uVar2;
      return dest;
    }
    if (len == 0) {
      return dest;
    }
    *dest = *src;
    uVar1 = src[len - 1];
    dest[len >> 1] = src[len >> 1];
    dest[len - 1] = uVar1;
    return dest;
  }
                    /* Unresolved local var: usize p@[???] */
  if (len < 0x40) {
                    /* Unresolved local var: usize a@[DW_OP_breg5(r5): 0; DW_OP_constu: 32;
                       DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: @Vector(16, u8)[16] * d@[???]
                       Unresolved local var: @Vector(16, u8)[16] * s@[???]
                       Unresolved local var: usize i@[???] */
    uVar18 = *(undefined8 *)(src + 8);
    uVar3 = (len & 0xffffffff) >> 1 & 0x10;
    lVar4 = len - uVar3;
    *(undefined8 *)dest = *(undefined8 *)src;
    *(undefined8 *)(dest + 8) = uVar18;
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[DW_OP_breg3(r3): 0;
                       DW_OP_breg6(r6): 0; DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: @Vector(16, u8)[16] * s@[???]
                       Unresolved local var: usize i@[???] */
    uVar18 = *(undefined8 *)(src + uVar3 + 8);
    *(undefined8 *)(dest + uVar3) = *(undefined8 *)(src + uVar3);
    *(undefined8 *)(dest + uVar3 + 8) = uVar18;
                    /* Unresolved local var: usize i@[???] */
    uVar18 = *(undefined8 *)(src + lVar4 + -8);
    *(undefined8 *)(dest + lVar4 + -0x10) = *(undefined8 *)(src + lVar4 + -0x10);
    *(undefined8 *)(dest + lVar4 + -8) = uVar18;
                    /* Unresolved local var: @Vector(16, u8)[16] * s@[DW_OP_breg4(r4): -16;
                       DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
    uVar18 = *(undefined8 *)(src + (len - 8));
    *(undefined8 *)(dest + (len - 0x10)) = *(undefined8 *)(src + (len - 0x10));
    *(undefined8 *)(dest + (len - 8)) = uVar18;
    return dest;
  }
                    /* Unresolved local var: usize n@[???]
                       Unresolved local var: u8 * d@[???]
                       Unresolved local var: u8 * s@[???]
                       Unresolved local var: usize offset@[???] */
  uVar3 = (ulong)src & 0xf;
  uVar18 = *(undefined8 *)(src + 8);
  lVar4 = 0;
  uVar5 = (uVar3 + len) - 0x10;
  *(undefined8 *)dest = *(undefined8 *)src;
  *(undefined8 *)(dest + 8) = uVar18;
                    /* Unresolved local var: usize loop_count@[???] */
  uVar6 = (uVar5 & 0xffffffff) >> 4 & 7;
  if (6 < (uVar5 >> 4) - 1) {
    lVar7 = -uVar3;
    puVar10 = dest + 0x70;
    puVar11 = dest + 0x60;
    puVar17 = dest + 0x50;
    puVar16 = dest + 0x40;
    puVar15 = dest + 0x30;
    puVar14 = dest + 0x20;
    puVar13 = dest + 0x10;
    lVar9 = ((uVar5 >> 7) * 8 - 8 >> 3) + 1;
    lVar4 = 0;
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[???] */
    puVar12 = src;
    puVar8 = dest;
    do {
      puVar8 = puVar8 + 0x80;
      lVar4 = lVar4 + 8;
      uVar18 = *(undefined8 *)(puVar12 + lVar7 + 0x18);
      *(undefined8 *)(puVar13 + lVar7) = *(undefined8 *)(puVar12 + lVar7 + 0x10);
      *(undefined8 *)(puVar13 + lVar7 + 8) = uVar18;
      uVar18 = *(undefined8 *)(puVar12 + lVar7 + 0x28);
      puVar13 = puVar13 + 0x80;
      *(undefined8 *)(puVar14 + lVar7) = *(undefined8 *)(puVar12 + lVar7 + 0x20);
      *(undefined8 *)(puVar14 + lVar7 + 8) = uVar18;
      uVar18 = *(undefined8 *)(puVar12 + lVar7 + 0x38);
      puVar14 = puVar14 + 0x80;
      *(undefined8 *)(puVar15 + lVar7) = *(undefined8 *)(puVar12 + lVar7 + 0x30);
      *(undefined8 *)(puVar15 + lVar7 + 8) = uVar18;
      uVar18 = *(undefined8 *)(puVar12 + lVar7 + 0x48);
      puVar15 = puVar15 + 0x80;
      *(undefined8 *)(puVar16 + lVar7) = *(undefined8 *)(puVar12 + lVar7 + 0x40);
      *(undefined8 *)(puVar16 + lVar7 + 8) = uVar18;
      uVar18 = *(undefined8 *)(puVar12 + lVar7 + 0x58);
      puVar16 = puVar16 + 0x80;
      *(undefined8 *)(puVar17 + lVar7) = *(undefined8 *)(puVar12 + lVar7 + 0x50);
      *(undefined8 *)(puVar17 + lVar7 + 8) = uVar18;
      uVar18 = *(undefined8 *)(puVar12 + lVar7 + 0x68);
      puVar17 = puVar17 + 0x80;
      *(undefined8 *)(puVar11 + lVar7) = *(undefined8 *)(puVar12 + lVar7 + 0x60);
      *(undefined8 *)(puVar11 + lVar7 + 8) = uVar18;
      uVar18 = *(undefined8 *)(puVar12 + lVar7 + 0x78);
      puVar11 = puVar11 + 0x80;
      *(undefined8 *)(puVar10 + lVar7) = *(undefined8 *)(puVar12 + lVar7 + 0x70);
      *(undefined8 *)(puVar10 + lVar7 + 8) = uVar18;
      uVar18 = *(undefined8 *)(puVar12 + lVar7 + 0x88);
      puVar10 = puVar10 + 0x80;
      *(undefined8 *)(puVar8 + lVar7) = *(undefined8 *)(puVar12 + lVar7 + 0x80);
      *(undefined8 *)(puVar8 + lVar7 + 8) = uVar18;
      lVar9 = lVar9 + -1;
      puVar12 = puVar12 + 0x80;
    } while (lVar9 != 0);
    if (uVar6 == 0) goto LAB_01015c70;
  }
  lVar4 = lVar4 * 0x10 - uVar3;
  do {
    lVar4 = lVar4 + 0x10;
    uVar18 = *(undefined8 *)(src + lVar4 + 8);
    *(undefined8 *)(dest + lVar4) = *(undefined8 *)(src + lVar4);
    *(undefined8 *)(dest + lVar4 + 8) = uVar18;
    uVar6 = uVar6 - 1;
  } while (uVar6 != 0);
LAB_01015c70:
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[DW_OP_breg6(r6): -16;
                       DW_OP_stack_value]
                       Unresolved local var: @Vector(16, u8)[16] * s@[DW_OP_breg4(r4): -16;
                       DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
  uVar18 = *(undefined8 *)(src + (len - 8));
  *(undefined8 *)(dest + (len - 0x10)) = *(undefined8 *)(src + (len - 0x10));
  *(undefined8 *)(dest + (len - 8)) = uVar18;
  return dest;
}

