
____u8 memmoveFast(____u8 dest,____u8 src,usize len)

{
  u8 uVar1;
  u8 uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  undefined4 *puVar7;
  undefined4 uVar8;
  ____u8 puVar9;
  undefined4 uVar10;
  int iVar11;
  ____u8 puVar12;
  undefined4 uVar13;
  
                    /* Unresolved local var: usize dest_address@[???]
                       Unresolved local var: usize src_address@[???] */
  if (0xf < len) {
    if (src < dest) {
                    /* Unresolved local var: u8[4] start_bytes@[???]
                       Unresolved local var: u8[4] end_bytes@[???]
                       Unresolved local var: usize d_addr@[???]
                       Unresolved local var: usize * d@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize * s@[???]
                       Unresolved local var: usize loop_count@[???]
                       Unresolved local var: usize i@[???] */
      uVar10 = *(undefined4 *)src;
      uVar8 = *(undefined4 *)(src + (len - 4));
      uVar6 = ((uint)(dest + len) & 0xfffffffc) - (int)dest >> 2;
      if (uVar6 != 0) {
        puVar7 = (undefined4 *)(((uint)(dest + len) & 0xfffffffc) - 4);
        iVar5 = (int)puVar7 - (int)dest;
        puVar9 = src + iVar5;
        do {
          uVar13 = *(undefined4 *)puVar9;
          puVar9 = puVar9 + -4;
          *puVar7 = uVar13;
          puVar7 = puVar7 + -1;
        } while (puVar9 != src + iVar5 + uVar6 * -4);
      }
      *(undefined4 *)dest = uVar10;
      *(undefined4 *)(dest + (len - 4)) = uVar8;
    }
    else {
                    /* Unresolved local var: usize alignment_offset@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: u8 * s@[???]
                       Unresolved local var: u8 * d@[???]
                       Unresolved local var: u8[4] head@[???]
                       Unresolved local var: u8[4] tail@[???] */
      iVar11 = 4 - ((uint)src & 3);
      uVar6 = (uint)(src + 3) & 3;
      iVar5 = *(int *)(src + 3 + -uVar6);
      puVar9 = src + iVar11;
      puVar12 = dest + iVar11;
      uVar3 = (uint)src & 3;
      uVar4 = *(uint *)(src + -uVar3);
      uVar8 = *(undefined4 *)(src + (len - 4));
      do {
                    /* Unresolved local var: usize s@[???] */
        uVar10 = *(undefined4 *)puVar9;
        puVar9 = puVar9 + 4;
        *(undefined4 *)puVar12 = uVar10;
        puVar12 = puVar12 + 4;
      } while (puVar9 != src + ((len - iVar11 & 0xfffffffc) - ((uint)src & 3)) + 4);
      *(undefined4 *)(dest + (len - 4)) = uVar8;
      *(uint *)dest =
           (iVar5 << (3 - uVar6) * 8 | 0xffffffffU >> (uVar6 + 1) * 8 & 4) & -1 << (4 - uVar3) * 8 |
           uVar4 >> uVar3 * 8;
    }
    return dest;
  }
  if (3 < len) {
                    /* Unresolved local var: usize a@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???]
                       Unresolved local var: u8[4] d3@[???]
                       Unresolved local var: u8[4] d2@[???]
                       Unresolved local var: u8[4] d1@[???]
                       Unresolved local var: u8[4] d0@[???] */
    iVar5 = len - 4;
    uVar6 = len >> 1 & 4;
    uVar13 = *(undefined4 *)(src + iVar5);
    uVar8 = *(undefined4 *)(src + (iVar5 - uVar6));
    uVar10 = *(undefined4 *)(src + uVar6);
    *(undefined4 *)dest = *(undefined4 *)src;
    *(undefined4 *)(dest + uVar6) = uVar10;
    *(undefined4 *)(dest + (iVar5 - uVar6)) = uVar8;
    *(undefined4 *)(dest + iVar5) = uVar13;
    return dest;
  }
                    /* Unresolved local var: usize b@[???]
                       Unresolved local var: u8 d0@[???]
                       Unresolved local var: u8 de@[???]
                       Unresolved local var: u8 db@[???] */
  if (len != 0) {
    uVar1 = src[len - 1];
    uVar2 = src[len >> 1];
    *dest = *src;
    dest[len >> 1] = uVar2;
    dest[len - 1] = uVar1;
  }
  return dest;
}

