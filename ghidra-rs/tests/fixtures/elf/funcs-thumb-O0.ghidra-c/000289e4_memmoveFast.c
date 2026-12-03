
____u8 memmoveFast(____u8 dest,____u8 src,usize len)

{
  u8 uVar1;
  u8 uVar2;
  undefined4 uVar3;
  ____u8 puVar4;
  uint uVar5;
  int iVar6;
  undefined8 *puVar7;
  int iVar8;
  ____u8 puVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  undefined8 uVar17;
  undefined8 uVar18;
  
                    /* Unresolved local var: usize dest_address@[???] */
  if (len < 0x10) {
    if (3 < len) {
                    /* Unresolved local var: usize a@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: u8[4] d0@[???]
                       Unresolved local var: usize pen@[???]
                       Unresolved local var: u8[4] d3@[???]
                       Unresolved local var: u8[4] d1@[???]
                       Unresolved local var: u8[4] d2@[???] */
      iVar6 = len - 4;
      uVar5 = len >> 1 & 4;
      uVar10 = *(undefined4 *)(src + iVar6);
      uVar11 = *(undefined4 *)(src + uVar5);
      uVar3 = *(undefined4 *)(src + (iVar6 - uVar5));
      *(undefined4 *)dest = *(undefined4 *)src;
      *(undefined4 *)(dest + uVar5) = uVar11;
      *(undefined4 *)(dest + (iVar6 - uVar5)) = uVar3;
      *(undefined4 *)(dest + iVar6) = uVar10;
      return dest;
    }
                    /* Unresolved local var: u8 db@[???]
                       Unresolved local var: u8 d0@[???]
                       Unresolved local var: u8 de@[???] */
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
    iVar6 = len - 0x10;
                    /* Unresolved local var: usize p@[???] */
    if (len < 0x40) {
                    /* Unresolved local var: u8[16] d0@[DW_OP_breg13(sp): 0]
                       Unresolved local var: u8[16] d1@[DW_OP_breg13(sp): +16]
                       Unresolved local var: u8[16] d2@[DW_OP_breg13(sp): +32]
                       Unresolved local var: u8[16] d3@[DW_OP_breg13(sp): +48]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???] */
      uVar12 = *(undefined8 *)(src + 8);
      uVar5 = len >> 1 & 0x10;
      uVar13 = *(undefined8 *)(src + iVar6);
      uVar14 = *(undefined8 *)(src + iVar6 + 8);
      uVar15 = *(undefined8 *)(src + uVar5);
      uVar16 = *(undefined8 *)(src + uVar5 + 8);
      uVar17 = *(undefined8 *)(src + (iVar6 - uVar5));
      uVar18 = *(undefined8 *)(src + (iVar6 - uVar5) + 8);
      *(undefined8 *)dest = *(undefined8 *)src;
      *(undefined8 *)(dest + 8) = uVar12;
      *(undefined8 *)(dest + uVar5) = uVar15;
      *(undefined8 *)(dest + uVar5 + 8) = uVar16;
      *(undefined8 *)(dest + (iVar6 - uVar5)) = uVar17;
      *(undefined8 *)(dest + (iVar6 - uVar5) + 8) = uVar18;
    }
    else {
      if (dest <= src) {
                    /* Unresolved local var: u8[16] head@[???]
                       Unresolved local var: u8[16] tail@[???]
                       Unresolved local var: usize alignment_offset@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: u8 * d@[???]
                       Unresolved local var: u8 * s@[???] */
        uVar12 = *(undefined8 *)src;
        uVar15 = *(undefined8 *)(src + 8);
        iVar8 = 8 - ((uint)src & 7);
        uVar13 = *(undefined8 *)(src + iVar6);
        uVar14 = *(undefined8 *)(src + iVar6 + 8);
        uVar5 = len - iVar8 >> 4;
        do {
          puVar4 = src + iVar8;
          uVar5 = uVar5 - 1;
          uVar16 = *(undefined8 *)(puVar4 + 8);
          puVar9 = dest + iVar8;
          iVar8 = iVar8 + 0x10;
          *(undefined8 *)puVar9 = *(undefined8 *)puVar4;
          *(undefined8 *)(puVar9 + 8) = uVar16;
        } while (uVar5 != 0);
        *(undefined8 *)(dest + iVar6) = uVar13;
        *(undefined8 *)(dest + iVar6 + 8) = uVar14;
        *(undefined8 *)dest = uVar12;
        *(undefined8 *)(dest + 8) = uVar15;
        return dest;
      }
                    /* Unresolved local var: u8[16] end_bytes@[DW_OP_breg13(sp): +64]
                       Unresolved local var: u8[16] start_bytes@[???]
                       Unresolved local var: usize d_addr@[???]
                       Unresolved local var: @Vector(16, u8)[16] * d@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: @Vector(16, u8)[16] * s@[???]
                       Unresolved local var: usize loop_count@[???]
                       Unresolved local var: usize i@[???] */
      uVar12 = *(undefined8 *)src;
      uVar15 = *(undefined8 *)(src + 8);
      uVar13 = *(undefined8 *)(src + iVar6);
      uVar14 = *(undefined8 *)(src + iVar6 + 8);
      uVar5 = ((uint)(dest + len) & 0xfffffff8) - (int)dest >> 4;
      if (uVar5 != 0) {
        puVar7 = (undefined8 *)(((uint)(dest + len) & 0xfffffff8) - 0x10);
        puVar4 = src + ((int)puVar7 - (int)dest);
        do {
          uVar16 = *(undefined8 *)puVar4;
          uVar17 = *(undefined8 *)(puVar4 + 8);
          puVar4 = puVar4 + -0x10;
          uVar5 = uVar5 - 1;
          *puVar7 = uVar16;
          puVar7[1] = uVar17;
          puVar7 = puVar7 + -2;
        } while (uVar5 != 0);
      }
      *(undefined8 *)dest = uVar12;
      *(undefined8 *)(dest + 8) = uVar15;
    }
    *(undefined8 *)(dest + iVar6) = uVar13;
    *(undefined8 *)(dest + iVar6 + 8) = uVar14;
  }
  return dest;
}

