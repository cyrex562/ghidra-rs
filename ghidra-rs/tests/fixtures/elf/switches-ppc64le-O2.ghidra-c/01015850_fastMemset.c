
____u8 fastMemset(____u8 dest,c_int c,usize len)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  ushort uVar11;
  int iVar12;
  ulong uVar13;
  ulong *puVar14;
  ____u8 puVar15;
  ulong uVar16;
  long lVar17;
  long lVar18;
  undefined8 *puVar19;
  ulong in_vs0;
  ulong uVar20;
  undefined8 in_vs1;
  undefined8 in_f1;
  
                    /* Unresolved local var: u8 b@[DW_OP_breg4(r4): 0; DW_OP_stack_value]
                       Unresolved local var: u8 * d@[DW_OP_reg3(r3)] */
  if (len < 0x21) {
    if (len == 0) {
      return dest;
    }
    if (len < 5) {
      if (len < 3) {
                    /* Unresolved local var: u8 splatted@[???] */
        *dest = (u8)c;
                    /* Unresolved local var: u8 splatted@[???] */
        dest[len - 1] = (u8)c;
        return dest;
      }
                    /* Unresolved local var: u16 splatted@[???] */
      uVar11 = (ushort)c << 8 | (ushort)c & 0xff;
      *(ushort *)dest = uVar11;
      *(ushort *)(dest + (len - 2)) = uVar11;
      return dest;
    }
    if (len < 9) {
                    /* Unresolved local var: u32 splatted@[???] */
      iVar12 = (c & 0xffU) * 0x1010101;
      *(int *)dest = iVar12;
      *(int *)(dest + (len - 4)) = iVar12;
      return dest;
    }
    if (len < 0x11) {
                    /* Unresolved local var: u64 splatted@[???] */
      lVar17 = ((ulong)(uint)c & 0xff) * 0x101010101010101;
      *(long *)dest = lVar17;
      *(long *)(dest + (len - 8)) = lVar17;
      return dest;
    }
    uVar13 = (long)(int)(c & 0xff) * 0x1010101 & 0xffffffff;
    auVar7._8_8_ = uVar13;
    auVar7._0_8_ = in_vs0;
    auVar8._8_8_ = uVar13;
    auVar8._0_8_ = in_vs0;
    xxspltwOp(auVar7,auVar8);
    *(ulong *)dest = uVar13;
    *(ulong *)(dest + 8) = in_vs0;
    *(ulong *)(dest + (len - 0x10)) = uVar13;
    *(ulong *)(dest + (len - 8)) = in_vs0;
    return dest;
  }
                    /* Unresolved local var: usize begin_aligned@[???]
                       Unresolved local var: u8 * aligned_ptr@[???]
                       Unresolved local var: usize i@[???] */
  lVar17 = 0;
  uVar20 = (long)(int)(c & 0xffU) * 0x1010101 & 0xffffffff;
  uVar13 = (ulong)dest & 0xfffffffffffffff0;
  puVar15 = dest + (len - uVar13) + -0x11;
  uVar16 = ((ulong)puVar15 & 0xffffffff) >> 4 & 7;
  auVar1._8_8_ = uVar20;
  auVar1._0_8_ = in_vs0;
  auVar9._8_8_ = in_f1;
  auVar9._0_8_ = in_vs1;
  xxspltwOp(auVar1,auVar9);
  *(undefined8 *)dest = in_f1;
  *(undefined8 *)(dest + 8) = in_vs1;
  if (6 < ((ulong)puVar15 >> 4) - 1) {
    puVar19 = (undefined8 *)(uVar13 + 0x50);
    auVar2._8_8_ = uVar20;
    auVar2._0_8_ = in_vs0;
    auVar10._8_8_ = in_f1;
    auVar10._0_8_ = in_vs1;
    xxspltwOp(auVar2,auVar10);
    lVar18 = (((ulong)puVar15 >> 7) * 8 - 8 >> 3) + 1;
    lVar17 = 0;
    do {
      puVar19[-8] = in_f1;
      puVar19[-7] = in_vs1;
      puVar19[-6] = in_f1;
      puVar19[-5] = in_vs1;
      lVar17 = lVar17 + 8;
      puVar19[-4] = in_f1;
      puVar19[-3] = in_vs1;
      puVar19[-2] = in_f1;
      puVar19[-1] = in_vs1;
      *puVar19 = in_f1;
      puVar19[1] = in_vs1;
      puVar19[2] = in_f1;
      puVar19[3] = in_vs1;
      puVar19[4] = in_f1;
      puVar19[5] = in_vs1;
      puVar19[6] = in_f1;
      puVar19[7] = in_vs1;
      puVar19 = puVar19 + 0x10;
      lVar18 = lVar18 + -1;
    } while (lVar18 != 0);
    if (uVar16 == 0) goto LAB_0101594c;
  }
  auVar3._8_8_ = uVar20;
  auVar3._0_8_ = in_vs0;
  auVar4._8_8_ = uVar20;
  auVar4._0_8_ = in_vs0;
  xxspltwOp(auVar3,auVar4);
  puVar14 = (ulong *)(uVar13 + 0x10 + lVar17 * 0x10);
  do {
    *puVar14 = uVar20;
    puVar14[1] = in_vs0;
    puVar14 = puVar14 + 2;
    uVar16 = uVar16 - 1;
  } while (uVar16 != 0);
LAB_0101594c:
  uVar13 = (long)(int)(c & 0xffU) * 0x1010101 & 0xffffffff;
  auVar5._8_8_ = uVar13;
  auVar5._0_8_ = in_vs0;
  auVar6._8_8_ = uVar13;
  auVar6._0_8_ = in_vs0;
  xxspltwOp(auVar5,auVar6);
  *(ulong *)(dest + (len - 0x10)) = uVar13;
  *(ulong *)(dest + (len - 8)) = in_vs0;
  return dest;
}

