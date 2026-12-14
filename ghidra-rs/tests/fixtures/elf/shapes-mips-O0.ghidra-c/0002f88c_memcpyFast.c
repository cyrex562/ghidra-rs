
____u8 memcpyFast(____u8 dest,____const_u8 src,usize len)

{
  undefined4 uVar1;
  uint uVar2;
  ____const_u8 puVar3;
  ____u8 puVar4;
  int iVar5;
  
  if (0xf < len) {
                    /* Unresolved local var: usize alignment_offset@[???]
                       Unresolved local var: u8 * s@[???]
                       Unresolved local var: u8 * d@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize offset@[???]
                       Unresolved local var: usize * d@[DW_OP_reg4(a0)]
                       Unresolved local var: usize * s@[DW_OP_reg5(a1)]
                       Unresolved local var: usize i@[???] */
    iVar5 = 4 - ((uint)src & 3);
    puVar3 = src + iVar5;
    puVar4 = dest + iVar5;
    *(undefined4 *)dest = *(undefined4 *)src;
    do {
                    /* Unresolved local var: usize s@[???] */
      uVar1 = *(undefined4 *)puVar3;
      puVar3 = puVar3 + 4;
      *(undefined4 *)puVar4 = uVar1;
      puVar4 = puVar4 + 4;
    } while (puVar3 != src + ((len - iVar5 & 0xfffffffc) - ((uint)src & 3)) + 4);
                    /* Unresolved local var: usize * s@[DW_OP_reg2(v0)]
                       Unresolved local var: usize i@[???] */
    *(undefined4 *)(dest + (len - 4)) = *(undefined4 *)(src + (len - 4));
    return dest;
  }
  if (3 < len) {
                    /* Unresolved local var: usize a@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???]
                       Unresolved local var: usize * d@[DW_OP_reg4(a0)]
                       Unresolved local var: usize * s@[DW_OP_reg5(a1)]
                       Unresolved local var: usize i@[???] */
    *(undefined4 *)dest = *(undefined4 *)src;
    iVar5 = len - 4;
    uVar2 = len >> 1 & 4;
                    /* Unresolved local var: usize * s@[???]
                       Unresolved local var: usize i@[???] */
    *(undefined4 *)(dest + uVar2) = *(undefined4 *)(src + uVar2);
                    /* Unresolved local var: usize * s@[DW_OP_reg5(a1)]
                       Unresolved local var: usize i@[???] */
    *(undefined4 *)(dest + (iVar5 - uVar2)) = *(undefined4 *)(src + (iVar5 - uVar2));
                    /* Unresolved local var: usize * s@[DW_OP_reg3(v1)]
                       Unresolved local var: usize * d@[DW_OP_reg2(v0)]
                       Unresolved local var: usize i@[???] */
    *(undefined4 *)(dest + iVar5) = *(undefined4 *)(src + iVar5);
    return dest;
  }
  if (len != 0) {
    *dest = *src;
    dest[len >> 1] = src[len >> 1];
    dest[len - 1] = src[len - 1];
  }
  return dest;
}

