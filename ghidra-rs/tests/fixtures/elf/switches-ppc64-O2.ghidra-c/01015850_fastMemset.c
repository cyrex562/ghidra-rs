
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
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  ushort uVar14;
  int iVar13;
  ulong uVar15;
  ____u8 puVar16;
  ulong uVar17;
  long lVar18;
  long lVar19;
  undefined1 (*pauVar20) [16];
  ulong uVar21;
  undefined8 in_vs0;
  undefined1 in_vs1 [16];
  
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
      uVar14 = (ushort)c << 8 | (ushort)c & 0xff;
      *(ushort *)dest = uVar14;
      *(ushort *)(dest + (len - 2)) = uVar14;
      return dest;
    }
    if (len < 9) {
                    /* Unresolved local var: u32 splatted@[???] */
      iVar13 = (c & 0xffU) * 0x1010101;
      *(int *)dest = iVar13;
      *(int *)(dest + (len - 4)) = iVar13;
      return dest;
    }
    if (len < 0x11) {
                    /* Unresolved local var: u64 splatted@[???] */
      lVar18 = ((ulong)(uint)c & 0xff) * 0x101010101010101;
      *(long *)dest = lVar18;
      *(long *)(dest + (len - 8)) = lVar18;
      return dest;
    }
    uVar15 = (long)(int)(c & 0xff) * 0x1010101 & 0xffffffff;
    auVar9._0_8_ = uVar15;
    auVar9._8_8_ = in_vs0;
    auVar10._0_8_ = uVar15;
    auVar10._8_8_ = in_vs0;
    xxspltwOp(auVar9,auVar10);
    auVar11._0_8_ = uVar15;
    auVar11._8_8_ = in_vs0;
    *(undefined1 (*) [16])dest = auVar11;
    auVar12._0_8_ = uVar15;
    auVar12._8_8_ = in_vs0;
    *(undefined1 (*) [16])(dest + (len - 0x10)) = auVar12;
    return dest;
  }
                    /* Unresolved local var: usize begin_aligned@[???]
                       Unresolved local var: u8 * aligned_ptr@[???]
                       Unresolved local var: usize i@[???] */
  lVar18 = 0;
  uVar21 = (long)(int)(c & 0xffU) * 0x1010101 & 0xffffffff;
  uVar15 = (ulong)dest & 0xfffffffffffffff0;
  puVar16 = dest + (len - uVar15) + -0x11;
  uVar17 = ((ulong)puVar16 & 0xffffffff) >> 4 & 7;
  auVar1._0_8_ = uVar21;
  auVar1._8_8_ = in_vs0;
  xxspltwOp(auVar1,in_vs1);
  *(undefined1 (*) [16])dest = in_vs1;
  if (6 < ((ulong)puVar16 >> 4) - 1) {
    pauVar20 = (undefined1 (*) [16])(uVar15 + 0x50);
    auVar2._0_8_ = uVar21;
    auVar2._8_8_ = in_vs0;
    xxspltwOp(auVar2,in_vs1);
    lVar19 = (((ulong)puVar16 >> 7) * 8 - 8 >> 3) + 1;
    lVar18 = 0;
    do {
      pauVar20[-4] = in_vs1;
      pauVar20[-3] = in_vs1;
      lVar18 = lVar18 + 8;
      pauVar20[-2] = in_vs1;
      pauVar20[-1] = in_vs1;
      *pauVar20 = in_vs1;
      pauVar20[1] = in_vs1;
      pauVar20[2] = in_vs1;
      pauVar20[3] = in_vs1;
      pauVar20 = pauVar20 + 8;
      lVar19 = lVar19 + -1;
    } while (lVar19 != 0);
    if (uVar17 == 0) goto LAB_0101594c;
  }
  auVar3._0_8_ = uVar21;
  auVar3._8_8_ = in_vs0;
  auVar4._0_8_ = uVar21;
  auVar4._8_8_ = in_vs0;
  xxspltwOp(auVar3,auVar4);
  pauVar20 = (undefined1 (*) [16])(uVar15 + 0x10 + lVar18 * 0x10);
  do {
    auVar5._0_8_ = uVar21;
    auVar5._8_8_ = in_vs0;
    *pauVar20 = auVar5;
    pauVar20 = pauVar20 + 1;
    uVar17 = uVar17 - 1;
  } while (uVar17 != 0);
LAB_0101594c:
  uVar15 = (long)(int)(c & 0xffU) * 0x1010101 & 0xffffffff;
  auVar6._0_8_ = uVar15;
  auVar6._8_8_ = in_vs0;
  auVar7._0_8_ = uVar15;
  auVar7._8_8_ = in_vs0;
  xxspltwOp(auVar6,auVar7);
  auVar8._0_8_ = uVar15;
  auVar8._8_8_ = in_vs0;
  *(undefined1 (*) [16])(dest + (len - 0x10)) = auVar8;
  return dest;
}

