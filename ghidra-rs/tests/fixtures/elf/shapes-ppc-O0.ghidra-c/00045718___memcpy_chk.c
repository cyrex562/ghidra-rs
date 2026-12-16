
____u8 __memcpy_chk(____u8 dest,____const_u8 src,usize n,usize dest_n)

{
  u8 uVar1;
  undefined8 in_r0;
  undefined4 in_register_00000018;
  undefined4 uVar2;
  undefined4 in_register_00000028;
  undefined4 in_register_00000030;
  undefined4 *puVar5;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong in_r7;
  longlong lVar6;
  uint uVar7;
  ____u8 puVar8;
  int iVar9;
  ulonglong in_r11;
  ulonglong uVar10;
  ulonglong uVar11;
  
  uVar4 = CONCAT44(in_register_00000030,dest_n);
  uVar10 = CONCAT44(in_register_00000028,n);
  if (n <= dest_n) {
    if (n < 0x10) {
      if (n < 4) {
        if (n != 0) {
          *dest = *src;
          uVar1 = src[n - 1];
          dest[n >> 1] = src[n >> 1];
          dest[n - 1] = uVar1;
        }
        return dest;
      }
                    /* Unresolved local var: usize a@[DW_OP_breg5(r5): 0; DW_OP_lit8; DW_OP_and;
                       DW_OP_stack_value]
                       Unresolved local var: usize b@[???]
                       Unresolved local var: usize pen@[???]
                       Unresolved local var: usize last@[???]
                       Unresolved local var: usize * d@[???]
                       Unresolved local var: usize * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar7 = n >> 1 & 4;
                    /* Unresolved local var: usize * d@[???]
                       Unresolved local var: usize * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar2 = *(undefined4 *)(src + uVar7);
      *(undefined4 *)dest = *(undefined4 *)src;
      *(undefined4 *)(dest + uVar7) = uVar2;
                    /* Unresolved local var: usize * s@[???]
                       Unresolved local var: usize i@[???] */
                    /* Unresolved local var: usize * s@[DW_OP_breg4(r4): 0; DW_OP_plus_uconst:
                       4294967292; DW_OP_stack_value]
                       Unresolved local var: usize i@[???] */
      uVar2 = *(undefined4 *)(src + (n - 4));
      *(undefined4 *)(dest + (n - uVar7) + -4) = *(undefined4 *)(src + (n - uVar7) + -4);
    }
    else {
                    /* Unresolved local var: usize n@[???]
                       Unresolved local var: u8 * d@[???]
                       Unresolved local var: u8 * s@[???]
                       Unresolved local var: usize offset@[???]
                       Unresolved local var: usize * d@[DW_OP_reg3(r3)]
                       Unresolved local var: usize * s@[DW_OP_reg4(r4)]
                       Unresolved local var: usize i@[???] */
                    /* Unresolved local var: usize loop_count@[???] */
      puVar5 = (undefined4 *)((uint)src & 0xfffffffc);
      *(undefined4 *)dest = *(undefined4 *)src;
      uVar10 = (((ZEXT48(src) & 3) + uVar10) - 4 & 0xffffffff) >> 2;
      lVar6 = CONCAT44(in_register_00000018,dest) - (ZEXT48(src) & 3);
      do {
        puVar5 = puVar5 + 1;
                    /* Unresolved local var: usize s@[???] */
        lVar6 = lVar6 + 4;
        *(undefined4 *)lVar6 = *puVar5;
        uVar10 = uVar10 - 1;
      } while (uVar10 != 0);
                    /* Unresolved local var: usize * s@[???]
                       Unresolved local var: usize i@[???] */
      uVar2 = *(undefined4 *)(src + (n - 4));
    }
    *(undefined4 *)(dest + (n - 4)) = uVar2;
    return dest;
  }
  trapWord(0x1f,in_r0,in_r0);
  if (dest_n != 0) {
    puVar8 = dest + -1;
    in_r11 = 0;
    in_r7 = uVar4;
    uVar11 = uVar4;
    do {
      puVar8 = puVar8 + 1;
      if (*puVar8 == 0) goto LAB_00045838;
      in_r7 = in_r7 - 1;
      in_r11 = in_r11 + 1;
      uVar11 = uVar11 - 1;
    } while (uVar11 != 0);
  }
  while( true ) {
    trapWord(0x1f,in_r0,in_r0);
LAB_00045838:
    lVar6 = CONCAT44(in_register_00000018,dest) + in_r11;
    iVar9 = 0;
    if ((uVar10 & 0xffffffff) == 0) break;
    uVar11 = uVar10 - 1;
    if ((~in_r11 + uVar4 & 0xffffffff) <= (uVar10 - 1 & 0xffffffff)) {
      uVar11 = ~in_r11 + uVar4;
    }
    src = src + -1;
    uVar10 = lVar6 - 1;
    lVar3 = uVar11 + 1;
    iVar9 = 0;
    do {
      src = src + 1;
      uVar4 = (ulonglong)*src;
      if (uVar4 == 0) goto LAB_000458a0;
      *(u8 *)((int)uVar10 + 1) = *src;
      uVar10 = uVar10 + 1;
      in_r7 = in_r7 - 1;
      iVar9 = iVar9 + 1;
      lVar3 = lVar3 + -1;
    } while (lVar3 != 0);
    if ((in_r7 & 0xffffffff) != 0) break;
  }
LAB_000458a0:
  *(undefined1 *)((int)lVar6 + iVar9) = 0;
  return dest;
}

