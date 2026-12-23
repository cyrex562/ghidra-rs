
____u8 memmoveFast(____u8 dest,____u8 src,usize len)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  u8 uVar4;
  u8 uVar5;
  ulong uVar6;
  long lVar7;
  undefined8 *puVar8;
  ____u8 puVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  
                    /* Unresolved local var: usize dest_address@[???]
                       Unresolved local var: usize src_address@[???] */
  if (len < 0x10) {
    if (len < 4) {
                    /* Unresolved local var: usize b@[???]
                       Unresolved local var: u8 d0@[???]
                       Unresolved local var: u8 de@[???]
                       Unresolved local var: u8 db@[???] */
      if (len != 0) {
        uVar4 = src[len - 1];
        uVar5 = src[len >> 1];
        *dest = *src;
        dest[len >> 1] = uVar5;
        dest[len - 1] = uVar4;
        return dest;
      }
    }
    else {
                    /* Unresolved local var: usize a@[DW_OP_breg2(x2): 0; DW_OP_lit8; DW_OP_and;
                       DW_OP_stack_value]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: u8[4] d0@[???]
                       Unresolved local var: u8[4] d3@[???]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???]
                       Unresolved local var: u8[4] d1@[???]
                       Unresolved local var: u8[4] d2@[???] */
      lVar7 = len - 4;
      uVar1 = *(undefined4 *)(src + lVar7);
      uVar6 = len >> 1 & 4;
      uVar2 = *(undefined4 *)(src + uVar6);
      uVar3 = *(undefined4 *)(src + (lVar7 - uVar6));
      *(undefined4 *)dest = *(undefined4 *)src;
      *(undefined4 *)(dest + uVar6) = uVar2;
      *(undefined4 *)(dest + (lVar7 - uVar6)) = uVar3;
      *(undefined4 *)(dest + lVar7) = uVar1;
    }
    return dest;
  }
                    /* Unresolved local var: usize p@[???] */
  if (len < 0x40) {
                    /* Unresolved local var: u8[16] d0@[DW_OP_breg31(sp): 0]
                       Unresolved local var: u8[16] d1@[DW_OP_breg31(sp): +16]
                       Unresolved local var: u8[16] d2@[DW_OP_breg31(sp): +32]
                       Unresolved local var: u8[16] d3@[DW_OP_breg31(sp): +48]
                       Unresolved local var: usize a@[DW_OP_breg2(x2): 0; DW_OP_constu: 32;
                       DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???] */
    lVar7 = len - 0x10;
    uVar10 = *(undefined8 *)src;
    uVar13 = *(undefined8 *)(src + lVar7 + 8);
    uVar12 = *(undefined8 *)(src + lVar7);
    uVar6 = len >> 1 & 0x10;
    uVar11 = *(undefined8 *)(src + uVar6 + 8);
    uVar14 = *(undefined8 *)(src + uVar6);
    uVar16 = *(undefined8 *)(src + (lVar7 - uVar6) + 8);
    uVar15 = *(undefined8 *)(src + (lVar7 - uVar6));
    *(undefined8 *)(dest + 8) = *(undefined8 *)(src + 8);
    *(undefined8 *)dest = uVar10;
    *(undefined8 *)(dest + uVar6 + 8) = uVar11;
    *(undefined8 *)(dest + uVar6) = uVar14;
    *(undefined8 *)(dest + (lVar7 - uVar6) + 8) = uVar16;
    *(undefined8 *)(dest + (lVar7 - uVar6)) = uVar15;
    *(undefined8 *)(dest + lVar7 + 8) = uVar13;
    *(undefined8 *)(dest + lVar7) = uVar12;
    return dest;
  }
  if (dest <= src) {
                    /* Unresolved local var: u8[16] head@[???]
                       Unresolved local var: u8[16] tail@[???]
                       Unresolved local var: usize alignment_offset@[???]
                       Unresolved local var: usize n@[???] */
    lVar7 = 0x10 - ((ulong)src & 0xf);
    uVar12 = *(undefined8 *)(src + 8);
    uVar10 = *(undefined8 *)src;
    uVar14 = *(undefined8 *)(src + (len - 0x10) + 8);
    uVar13 = *(undefined8 *)(src + (len - 0x10));
    uVar6 = len - lVar7 >> 4;
    do {
                    /* Unresolved local var: @Vector(16, u8)[16] s@[???] */
      uVar11 = *(undefined8 *)(src + lVar7);
      uVar6 = uVar6 - 1;
      *(undefined8 *)(dest + lVar7 + 8) = *(undefined8 *)(src + lVar7 + 8);
      *(undefined8 *)(dest + lVar7) = uVar11;
      lVar7 = lVar7 + 0x10;
    } while (uVar6 != 0);
    *(undefined8 *)(dest + (len - 0x10) + 8) = uVar14;
    *(undefined8 *)(dest + (len - 0x10)) = uVar13;
    *(undefined8 *)(dest + 8) = uVar12;
    *(undefined8 *)dest = uVar10;
    return dest;
  }
                    /* Unresolved local var: u8[16] end_bytes@[DW_OP_breg31(sp): +64]
                       Unresolved local var: u8[16] start_bytes@[???]
                       Unresolved local var: usize d_addr@[???]
                       Unresolved local var: @Vector(16, u8)[16] * d@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: @Vector(16, u8)[16] * s@[???]
                       Unresolved local var: usize loop_count@[???]
                       Unresolved local var: usize i@[???] */
  uVar14 = *(undefined8 *)(src + 8);
  uVar13 = *(undefined8 *)src;
  uVar12 = *(undefined8 *)(src + (len - 0x10) + 8);
  uVar10 = *(undefined8 *)(src + (len - 0x10));
  uVar6 = ((ulong)(dest + len) & 0xfffffffffffffff0) - (long)dest >> 4;
  if (uVar6 != 0) {
    puVar8 = (undefined8 *)(((ulong)(dest + len) & 0xfffffffffffffff0) - 0x10);
    puVar9 = src + ((long)puVar8 - (long)dest);
    do {
      uVar11 = *(undefined8 *)puVar9;
      uVar6 = uVar6 - 1;
      puVar8[1] = *(undefined8 *)(puVar9 + 8);
      *puVar8 = uVar11;
      puVar8 = puVar8 + -2;
      puVar9 = puVar9 + -0x10;
    } while (uVar6 != 0);
  }
  *(undefined8 *)(dest + 8) = uVar14;
  *(undefined8 *)dest = uVar13;
  *(undefined8 *)(dest + (len - 0x10) + 8) = uVar12;
  *(undefined8 *)(dest + (len - 0x10)) = uVar10;
  return dest;
}

