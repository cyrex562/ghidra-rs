
____u8 memcpyFast(____u8 dest,____const_u8 src,usize len)

{
  u8 uVar1;
  undefined4 uVar2;
  ____u8 puVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  ulong uVar6;
  long lVar7;
  ulong uVar8;
  ulong uVar9;
  long lVar10;
  ____u8 puVar11;
  long lVar12;
  ____u8 puVar13;
  ____u8 puVar14;
  ____const_u8 puVar15;
  ____u8 puVar16;
  ____u8 puVar17;
  ____u8 puVar18;
  ____u8 puVar19;
  ____u8 puVar20;
  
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
      uVar6 = (len & 0xffffffff) >> 1 & 4;
      *(undefined4 *)dest = *(undefined4 *)src;
                    /* Unresolved local var: u32 * d@[DW_OP_breg3(r3): 0; DW_OP_breg6(r6): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: u32 * s@[DW_OP_breg4(r4): 0; DW_OP_breg6(r6): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
      *(undefined4 *)(dest + uVar6) = *(undefined4 *)(src + uVar6);
                    /* Unresolved local var: u32 * d@[DW_OP_breg7(r7): -4; DW_OP_stack_value]
                       Unresolved local var: u32 * s@[???]
                       Unresolved local var: usize i@[???] */
                    /* Unresolved local var: u32 * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar2 = *(undefined4 *)(src + (len - 4));
      *(undefined4 *)(dest + (len - uVar6) + -4) = *(undefined4 *)(src + (len - uVar6) + -4);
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
    uVar2 = *(undefined4 *)(src + 4);
    uVar4 = *(undefined4 *)(src + 8);
    uVar5 = *(undefined4 *)(src + 0xc);
    uVar6 = (len & 0xffffffff) >> 1 & 0x10;
    lVar7 = len - uVar6;
    *(undefined4 *)dest = *(undefined4 *)src;
    *(undefined4 *)(dest + 4) = uVar2;
    *(undefined4 *)(dest + 8) = uVar4;
    *(undefined4 *)(dest + 0xc) = uVar5;
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[DW_OP_breg3(r3): 0;
                       DW_OP_breg6(r6): 0; DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: @Vector(16, u8)[16] * s@[???]
                       Unresolved local var: usize i@[???] */
    puVar15 = src + uVar6;
    uVar2 = *(undefined4 *)(puVar15 + 4);
    uVar4 = *(undefined4 *)(puVar15 + 8);
    uVar5 = *(undefined4 *)(puVar15 + 0xc);
    puVar11 = dest + uVar6;
    *(undefined4 *)puVar11 = *(undefined4 *)puVar15;
    *(undefined4 *)(puVar11 + 4) = uVar2;
    *(undefined4 *)(puVar11 + 8) = uVar4;
    *(undefined4 *)(puVar11 + 0xc) = uVar5;
                    /* Unresolved local var: usize i@[???] */
    uVar2 = *(undefined4 *)(src + lVar7 + -0xc);
    uVar4 = *(undefined4 *)(src + lVar7 + -8);
    uVar5 = *(undefined4 *)(src + lVar7 + -4);
    *(undefined4 *)(dest + lVar7 + -0x10) = *(undefined4 *)(src + lVar7 + -0x10);
    *(undefined4 *)(dest + lVar7 + -0xc) = uVar2;
    *(undefined4 *)(dest + lVar7 + -8) = uVar4;
    *(undefined4 *)(dest + lVar7 + -4) = uVar5;
                    /* Unresolved local var: @Vector(16, u8)[16] * s@[DW_OP_breg4(r4): -16;
                       DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
    uVar2 = *(undefined4 *)(src + (len - 0xc));
    uVar4 = *(undefined4 *)(src + (len - 8));
    uVar5 = *(undefined4 *)(src + (len - 4));
    *(undefined4 *)(dest + (len - 0x10)) = *(undefined4 *)(src + (len - 0x10));
    *(undefined4 *)(dest + (len - 0xc)) = uVar2;
    *(undefined4 *)(dest + (len - 8)) = uVar4;
    *(undefined4 *)(dest + (len - 4)) = uVar5;
    return dest;
  }
                    /* Unresolved local var: usize n@[???]
                       Unresolved local var: u8 * d@[???]
                       Unresolved local var: u8 * s@[???]
                       Unresolved local var: usize offset@[???] */
  uVar6 = (ulong)src & 0xf;
  uVar2 = *(undefined4 *)(src + 4);
  uVar4 = *(undefined4 *)(src + 8);
  uVar5 = *(undefined4 *)(src + 0xc);
  lVar7 = 0;
  uVar8 = (uVar6 + len) - 0x10;
  *(undefined4 *)dest = *(undefined4 *)src;
  *(undefined4 *)(dest + 4) = uVar2;
  *(undefined4 *)(dest + 8) = uVar4;
  *(undefined4 *)(dest + 0xc) = uVar5;
                    /* Unresolved local var: usize loop_count@[???] */
  uVar9 = (uVar8 & 0xffffffff) >> 4 & 7;
  if (6 < (uVar8 >> 4) - 1) {
    lVar10 = -uVar6;
    puVar13 = dest + 0x70;
    puVar14 = dest + 0x60;
    puVar20 = dest + 0x50;
    puVar19 = dest + 0x40;
    puVar18 = dest + 0x30;
    puVar17 = dest + 0x20;
    puVar16 = dest + 0x10;
    lVar12 = ((uVar8 >> 7) * 8 - 8 >> 3) + 1;
    lVar7 = 0;
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[???] */
    puVar15 = src;
    puVar11 = dest;
    do {
      puVar11 = puVar11 + 0x80;
      lVar7 = lVar7 + 8;
      uVar2 = *(undefined4 *)(puVar15 + lVar10 + 0x14);
      uVar4 = *(undefined4 *)(puVar15 + lVar10 + 0x18);
      uVar5 = *(undefined4 *)(puVar15 + lVar10 + 0x1c);
      puVar3 = puVar16 + lVar10;
      *(undefined4 *)puVar3 = *(undefined4 *)(puVar15 + lVar10 + 0x10);
      *(undefined4 *)(puVar3 + 4) = uVar2;
      *(undefined4 *)(puVar3 + 8) = uVar4;
      *(undefined4 *)(puVar3 + 0xc) = uVar5;
      uVar2 = *(undefined4 *)(puVar15 + lVar10 + 0x24);
      uVar4 = *(undefined4 *)(puVar15 + lVar10 + 0x28);
      uVar5 = *(undefined4 *)(puVar15 + lVar10 + 0x2c);
      puVar16 = puVar16 + 0x80;
      puVar3 = puVar17 + lVar10;
      *(undefined4 *)puVar3 = *(undefined4 *)(puVar15 + lVar10 + 0x20);
      *(undefined4 *)(puVar3 + 4) = uVar2;
      *(undefined4 *)(puVar3 + 8) = uVar4;
      *(undefined4 *)(puVar3 + 0xc) = uVar5;
      uVar2 = *(undefined4 *)(puVar15 + lVar10 + 0x34);
      uVar4 = *(undefined4 *)(puVar15 + lVar10 + 0x38);
      uVar5 = *(undefined4 *)(puVar15 + lVar10 + 0x3c);
      puVar17 = puVar17 + 0x80;
      puVar3 = puVar18 + lVar10;
      *(undefined4 *)puVar3 = *(undefined4 *)(puVar15 + lVar10 + 0x30);
      *(undefined4 *)(puVar3 + 4) = uVar2;
      *(undefined4 *)(puVar3 + 8) = uVar4;
      *(undefined4 *)(puVar3 + 0xc) = uVar5;
      uVar2 = *(undefined4 *)(puVar15 + lVar10 + 0x44);
      uVar4 = *(undefined4 *)(puVar15 + lVar10 + 0x48);
      uVar5 = *(undefined4 *)(puVar15 + lVar10 + 0x4c);
      puVar18 = puVar18 + 0x80;
      puVar3 = puVar19 + lVar10;
      *(undefined4 *)puVar3 = *(undefined4 *)(puVar15 + lVar10 + 0x40);
      *(undefined4 *)(puVar3 + 4) = uVar2;
      *(undefined4 *)(puVar3 + 8) = uVar4;
      *(undefined4 *)(puVar3 + 0xc) = uVar5;
      uVar2 = *(undefined4 *)(puVar15 + lVar10 + 0x54);
      uVar4 = *(undefined4 *)(puVar15 + lVar10 + 0x58);
      uVar5 = *(undefined4 *)(puVar15 + lVar10 + 0x5c);
      puVar19 = puVar19 + 0x80;
      puVar3 = puVar20 + lVar10;
      *(undefined4 *)puVar3 = *(undefined4 *)(puVar15 + lVar10 + 0x50);
      *(undefined4 *)(puVar3 + 4) = uVar2;
      *(undefined4 *)(puVar3 + 8) = uVar4;
      *(undefined4 *)(puVar3 + 0xc) = uVar5;
      uVar2 = *(undefined4 *)(puVar15 + lVar10 + 100);
      uVar4 = *(undefined4 *)(puVar15 + lVar10 + 0x68);
      uVar5 = *(undefined4 *)(puVar15 + lVar10 + 0x6c);
      puVar20 = puVar20 + 0x80;
      puVar3 = puVar14 + lVar10;
      *(undefined4 *)puVar3 = *(undefined4 *)(puVar15 + lVar10 + 0x60);
      *(undefined4 *)(puVar3 + 4) = uVar2;
      *(undefined4 *)(puVar3 + 8) = uVar4;
      *(undefined4 *)(puVar3 + 0xc) = uVar5;
      uVar2 = *(undefined4 *)(puVar15 + lVar10 + 0x74);
      uVar4 = *(undefined4 *)(puVar15 + lVar10 + 0x78);
      uVar5 = *(undefined4 *)(puVar15 + lVar10 + 0x7c);
      puVar14 = puVar14 + 0x80;
      puVar3 = puVar13 + lVar10;
      *(undefined4 *)puVar3 = *(undefined4 *)(puVar15 + lVar10 + 0x70);
      *(undefined4 *)(puVar3 + 4) = uVar2;
      *(undefined4 *)(puVar3 + 8) = uVar4;
      *(undefined4 *)(puVar3 + 0xc) = uVar5;
      uVar2 = *(undefined4 *)(puVar15 + lVar10 + 0x84);
      uVar4 = *(undefined4 *)(puVar15 + lVar10 + 0x88);
      uVar5 = *(undefined4 *)(puVar15 + lVar10 + 0x8c);
      puVar13 = puVar13 + 0x80;
      puVar3 = puVar11 + lVar10;
      *(undefined4 *)puVar3 = *(undefined4 *)(puVar15 + lVar10 + 0x80);
      *(undefined4 *)(puVar3 + 4) = uVar2;
      *(undefined4 *)(puVar3 + 8) = uVar4;
      *(undefined4 *)(puVar3 + 0xc) = uVar5;
      lVar12 = lVar12 + -1;
      puVar15 = puVar15 + 0x80;
    } while (lVar12 != 0);
    if (uVar9 == 0) goto LAB_01018430;
  }
  lVar7 = lVar7 * 0x10 - uVar6;
  do {
    lVar7 = lVar7 + 0x10;
    puVar15 = src + lVar7;
    uVar2 = *(undefined4 *)(puVar15 + 4);
    uVar4 = *(undefined4 *)(puVar15 + 8);
    uVar5 = *(undefined4 *)(puVar15 + 0xc);
    puVar11 = dest + lVar7;
    *(undefined4 *)puVar11 = *(undefined4 *)puVar15;
    *(undefined4 *)(puVar11 + 4) = uVar2;
    *(undefined4 *)(puVar11 + 8) = uVar4;
    *(undefined4 *)(puVar11 + 0xc) = uVar5;
    uVar9 = uVar9 - 1;
  } while (uVar9 != 0);
LAB_01018430:
                    /* Unresolved local var: @Vector(16, u8)[16] * d@[DW_OP_breg6(r6): -16;
                       DW_OP_stack_value]
                       Unresolved local var: @Vector(16, u8)[16] * s@[DW_OP_breg4(r4): -16;
                       DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
  uVar2 = *(undefined4 *)(src + (len - 0xc));
  uVar4 = *(undefined4 *)(src + (len - 8));
  uVar5 = *(undefined4 *)(src + (len - 4));
  *(undefined4 *)(dest + (len - 0x10)) = *(undefined4 *)(src + (len - 0x10));
  *(undefined4 *)(dest + (len - 0xc)) = uVar2;
  *(undefined4 *)(dest + (len - 8)) = uVar4;
  *(undefined4 *)(dest + (len - 4)) = uVar5;
  return dest;
}

