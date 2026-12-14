
____u8 __memcpy_chk(____u8 dest,____const_u8 src,usize n,usize dest_n)

{
  bool bVar1;
  undefined4 uVar2;
  uint uVar3;
  ____u8 in_v0;
  ____const_u8 puVar4;
  ____u8 puVar5;
  int iVar6;
  
  if (n <= dest_n) {
    if (n < 0x10) {
      if (3 < n) {
                    /* Unresolved local var: usize a@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???]
                       Unresolved local var: usize * d@[DW_OP_reg4(a0)]
                       Unresolved local var: usize * s@[DW_OP_reg5(a1)]
                       Unresolved local var: usize i@[???] */
        *(undefined4 *)dest = *(undefined4 *)src;
        iVar6 = n - 4;
        uVar3 = n >> 1 & 4;
                    /* Unresolved local var: usize * s@[???]
                       Unresolved local var: usize i@[???] */
        *(undefined4 *)(dest + uVar3) = *(undefined4 *)(src + uVar3);
                    /* Unresolved local var: usize * s@[DW_OP_reg5(a1)]
                       Unresolved local var: usize i@[???] */
        *(undefined4 *)(dest + (iVar6 - uVar3)) = *(undefined4 *)(src + (iVar6 - uVar3));
                    /* Unresolved local var: usize * s@[DW_OP_reg3(v1)]
                       Unresolved local var: usize * d@[DW_OP_reg2(v0)]
                       Unresolved local var: usize i@[???] */
        *(undefined4 *)(dest + iVar6) = *(undefined4 *)(src + iVar6);
        return dest;
      }
      if (n != 0) {
        *dest = *src;
        dest[n >> 1] = src[n >> 1];
        dest[n - 1] = src[n - 1];
        return dest;
      }
    }
    else {
                    /* Unresolved local var: usize alignment_offset@[???]
                       Unresolved local var: u8 * s@[???]
                       Unresolved local var: u8 * d@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize offset@[???]
                       Unresolved local var: usize * d@[DW_OP_reg4(a0)]
                       Unresolved local var: usize * s@[DW_OP_reg5(a1)]
                       Unresolved local var: usize i@[???] */
      iVar6 = 4 - ((uint)src & 3);
      puVar4 = src + iVar6;
      puVar5 = dest + iVar6;
      *(undefined4 *)dest = *(undefined4 *)src;
      do {
                    /* Unresolved local var: usize s@[???] */
        uVar2 = *(undefined4 *)puVar4;
        puVar4 = puVar4 + 4;
        *(undefined4 *)puVar5 = uVar2;
        puVar5 = puVar5 + 4;
      } while (puVar4 != src + ((n - iVar6 & 0xfffffffc) - ((uint)src & 3)) + 4);
                    /* Unresolved local var: usize * s@[DW_OP_reg2(v0)]
                       Unresolved local var: usize i@[???] */
      *(undefined4 *)(dest + (n - 4)) = *(undefined4 *)(src + (n - 4));
    }
    return dest;
  }
  trap(0);
  if (dest_n != 0) {
    in_v0 = dest;
    do {
      if (*in_v0 == 0) goto LAB_0002f49c;
      dest_n = dest_n - 1;
      in_v0 = in_v0 + 1;
    } while (dest_n != 0);
  }
  trap(0);
LAB_0002f49c:
  if (n != 0) {
    uVar3 = 0;
    do {
      if (src[uVar3] == 0) goto LAB_0002f4f0;
      in_v0[uVar3] = src[uVar3];
      bVar1 = dest_n - 1 != uVar3;
      uVar3 = uVar3 + 1;
    } while ((bVar1) && (uVar3 < n));
    if (dest_n != uVar3) goto LAB_0002f4f0;
    trap(0);
  }
  uVar3 = 0;
LAB_0002f4f0:
  in_v0[uVar3] = 0;
  return dest;
}

