
____u8 memmoveFast(____u8 dest,____u8 src,usize len)

{
  u8 uVar1;
  u8 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  uint uVar9;
  undefined4 *puVar10;
  int iVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  
                    /* Unresolved local var: usize dest_address@[???]
                       Unresolved local var: usize src_address@[???] */
  if (0xf < len) {
    if (dest <= src) {
                    /* Unresolved local var: u8[4] head@[???]
                       Unresolved local var: u8[4] tail@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: u8 * d@[???] */
      uVar3 = *(undefined4 *)src;
                    /* Unresolved local var: usize loop_count@[???] */
      puVar10 = (undefined4 *)((uint)src & 0xfffffffc);
      uVar4 = *(undefined4 *)(src + (len - 4));
      uVar13 = (((ZEXT48(src) & 3) + (ulonglong)len) - 4 & 0xffffffff) >> 2;
      lVar7 = ZEXT48(dest) - (ZEXT48(src) & 3);
      do {
        puVar10 = puVar10 + 1;
                    /* Unresolved local var: usize s@[???] */
        lVar7 = lVar7 + 4;
        *(undefined4 *)lVar7 = *puVar10;
        uVar13 = uVar13 - 1;
      } while (uVar13 != 0);
      *(undefined4 *)(dest + (len - 4)) = uVar4;
      *(undefined4 *)dest = uVar3;
      return dest;
    }
                    /* Unresolved local var: u8[4] end_bytes@[???]
                       Unresolved local var: usize d_addr@[???]
                       Unresolved local var: usize * d@[???]
                       Unresolved local var: u8[4] start_bytes@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize * s@[???]
                       Unresolved local var: usize loop_count@[???]
                       Unresolved local var: usize i@[???] */
    uVar8 = (ulonglong)len + ZEXT48(dest);
    uVar3 = *(undefined4 *)(src + (len - 4));
    uVar6 = uVar8 & 0xfffffffc;
    uVar4 = *(undefined4 *)src;
    uVar12 = uVar6 - ZEXT48(dest);
    uVar13 = (uVar12 & 0xffffffff) >> 2;
    if (uVar13 != 0) {
      lVar7 = ZEXT48(src) + uVar12;
      iVar11 = -4;
      do {
        lVar7 = lVar7 + -4;
        *(undefined4 *)((int)uVar6 + iVar11) = *(undefined4 *)lVar7;
        iVar11 = iVar11 + -4;
        uVar13 = uVar13 - 1;
      } while (uVar13 != 0);
    }
    *(undefined4 *)dest = uVar4;
    *(undefined4 *)((int)uVar8 + -4) = uVar3;
    return dest;
  }
  if (3 < len) {
                    /* Unresolved local var: usize a@[DW_OP_breg5(r5): 0; DW_OP_lit8; DW_OP_and;
                       DW_OP_stack_value]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: u8[4] d0@[???]
                       Unresolved local var: u8[4] d1@[???]
                       Unresolved local var: u8[4] d2@[???]
                       Unresolved local var: u8[4] d3@[???] */
    uVar9 = len >> 1 & 4;
    uVar5 = *(undefined4 *)(src + uVar9);
    uVar3 = *(undefined4 *)(src + (len - uVar9) + -4);
    uVar4 = *(undefined4 *)(src + (len - 4));
    *(undefined4 *)dest = *(undefined4 *)src;
    *(undefined4 *)(dest + uVar9) = uVar5;
    *(undefined4 *)(dest + (len - uVar9) + -4) = uVar3;
    *(undefined4 *)(dest + (len - 4)) = uVar4;
    return dest;
  }
                    /* Unresolved local var: usize b@[???]
                       Unresolved local var: u8 d0@[???]
                       Unresolved local var: u8 db@[???]
                       Unresolved local var: u8 de@[???] */
  if (len != 0) {
    uVar2 = src[len >> 1];
    uVar1 = src[len - 1];
    *dest = *src;
    dest[len >> 1] = uVar2;
    dest[len - 1] = uVar1;
  }
  return dest;
}

