
ulong putVarint64(ulong *param_1,ulong param_2)

{
  undefined1 (*pauVar1) [16];
  byte bVar2;
  bool bVar3;
  ulong uVar4;
  undefined1 *puVar5;
  undefined1 *puVar6;
  ulong uVar7;
  long lVar8;
  ulong uVar9;
  undefined1 (*pauVar10) [16];
  ulong uVar11;
  undefined8 *puVar12;
  ulong *puVar13;
  undefined8 *puVar14;
  undefined8 uVar15;
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auStack_1b [15];
  byte local_c;
  undefined8 uStack_b;
  
  if (param_2 >> 0x38 != 0) {
    auVar18._8_8_ = param_2;
    auVar18._0_8_ = param_2;
    auVar17._8_8_ = 0xffffffffffffffdc;
    auVar17._0_8_ = 0xffffffffffffffd5;
    auVar19._8_8_ = 0xffffffffffffffce;
    auVar19._0_8_ = 0xffffffffffffffc7;
    auVar20._8_8_ = 0xfffffffffffffff8;
    auVar20._0_8_ = 0xfffffffffffffff1;
    auVar17 = NEON_ushl(auVar18,auVar17,8);
    *(char *)(param_1 + 1) = (char)param_2;
    auVar19 = NEON_ushl(auVar18,auVar19,8);
    auVar20 = NEON_ushl(auVar18,auVar20,8);
    auVar16._8_8_ = 0xffffffffffffffea;
    auVar16._0_8_ = 0xffffffffffffffe3;
    auVar16 = NEON_ushl(auVar18,auVar16,8);
    *param_1 = CONCAT17(auVar20[8],
                        CONCAT16(auVar20[0],
                                 CONCAT15(auVar16[8],
                                          CONCAT14(auVar16[0],
                                                   CONCAT13(auVar17[8],
                                                            CONCAT12(auVar17[0],
                                                                     CONCAT11(auVar19[8],auVar19[0])
                                                                    )))))) | 0x8080808080808080;
    return 9;
  }
  uVar4 = 0;
  do {
    uVar9 = uVar4;
    bVar2 = (byte)param_2;
    param_2 = param_2 >> 7;
    auStack_1b[uVar9 + 0xf] = bVar2 | 0x80;
    uVar4 = uVar9 + 1;
  } while (param_2 != 0);
  local_c = local_c & 0x7f;
  if ((uint)uVar4 < 8) {
    uVar7 = 0;
  }
  else {
    if ((uint)uVar4 < 0x20) {
      uVar7 = 0;
    }
    else {
      uVar11 = uVar4 & 0xffffffffffffffe0;
      pauVar10 = (undefined1 (*) [16])(auStack_1b + uVar9);
      uVar7 = uVar4 & 0x7fffffe0;
      puVar13 = param_1 + 2;
      do {
        pauVar1 = pauVar10 + -1;
        auVar16 = *pauVar10;
        uVar11 = uVar11 - 0x20;
        pauVar10 = pauVar10 + -2;
        auVar16 = NEON_rev64(auVar16,1);
        auVar18 = NEON_rev64(*pauVar1,1);
        auVar16 = NEON_ext(auVar16,auVar16,8,1);
        auVar18 = NEON_ext(auVar18,auVar18,8,1);
        puVar13[-1] = auVar16._8_8_;
        puVar13[-2] = auVar16._0_8_;
        puVar13[1] = auVar18._8_8_;
        *puVar13 = auVar18._0_8_;
        puVar13 = puVar13 + 4;
      } while (uVar11 != 0);
      if (uVar4 == uVar7) {
        return uVar4;
      }
      if ((uVar4 & 0x18) == 0) {
        uVar9 = (~uVar4 | 0x1f) + uVar4;
        goto LAB_01073bac;
      }
    }
    puVar12 = (undefined8 *)((long)param_1 + uVar7);
    lVar8 = uVar7 - (uVar4 & 0xfffffffffffffff8);
    puVar14 = (undefined8 *)(auStack_1b + (uVar4 - uVar7) + 0xf);
    uVar7 = uVar4 & 0x7ffffff8;
    uVar9 = ~(uVar4 & 0xfffffffffffffff8) + uVar4;
    do {
      puVar14 = puVar14 + -1;
      lVar8 = lVar8 + 8;
      uVar15 = NEON_rev64(*puVar14,1);
      *puVar12 = uVar15;
      puVar12 = puVar12 + 1;
    } while (lVar8 != 0);
    if (uVar4 == uVar7) {
      return uVar4;
    }
  }
LAB_01073bac:
  lVar8 = uVar7 - uVar4;
  puVar5 = (undefined1 *)((long)param_1 + uVar7);
  puVar6 = auStack_1b + uVar9 + 0xf;
  do {
    bVar3 = lVar8 != -1;
    lVar8 = lVar8 + 1;
    *puVar5 = *puVar6;
    puVar5 = puVar5 + 1;
    puVar6 = puVar6 + -1;
  } while (bVar3);
  return uVar4;
}

