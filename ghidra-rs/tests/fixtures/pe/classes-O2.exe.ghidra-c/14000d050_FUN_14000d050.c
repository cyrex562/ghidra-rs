
ulonglong *
FUN_14000d050(ulonglong *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong uVar1;
  ulonglong *puVar2;
  short *psVar3;
  ulonglong *puVar4;
  short *psVar5;
  ulonglong uVar6;
  ulonglong *puVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined1 uVar17;
  undefined1 auVar15 [16];
  undefined1 auVar14 [16];
  undefined1 auVar13 [16];
  undefined1 auVar12 [16];
  undefined1 auVar11 [16];
  undefined1 auVar10 [16];
  undefined1 auVar16 [16];
  undefined1 auVar25 [16];
  undefined1 auVar24 [16];
  undefined1 auVar23 [16];
  undefined1 auVar22 [16];
  undefined1 auVar21 [16];
  undefined1 auVar20 [16];
  undefined1 auVar19 [16];
  undefined1 auVar18 [16];
  undefined1 auVar26 [16];
  ulonglong local_43;
  undefined1 auStack_3b [3];
  
  puVar7 = &local_43;
  puVar4 = puVar7;
  puVar2 = (ulonglong *)FUN_14000e160((byte *)puVar7,(uint)param_2);
  uVar9 = (longlong)puVar2 - (longlong)puVar7;
  if (0x7ffffffffffffff5 < uVar9) {
                    /* WARNING: Subroutine does not return */
    FUN_14000a4b0(puVar4,param_2,param_3,param_4);
  }
  if (uVar9 < 0xb) {
    *(char *)param_1 = (char)uVar9 * '\x02';
    psVar3 = (short *)((longlong)param_1 + 2);
  }
  else {
    uVar8 = (uVar9 & 0x7ffffffffffffffc) + 4;
    uVar6 = 0xe;
    if (uVar8 != 0xc) {
      uVar6 = uVar8;
    }
    psVar3 = (short *)FUN_140004c30(uVar6 * 2,param_2,param_3,param_4);
    *param_1 = uVar6 | 1;
    param_1[1] = uVar9;
    param_1[2] = (ulonglong)psVar3;
  }
  if (puVar7 != puVar2) {
    if (uVar9 < 0x10) {
      psVar5 = psVar3;
    }
    else {
      uVar8 = uVar9 & 0x7ffffffffffffff0;
      psVar5 = psVar3 + uVar8;
      puVar7 = (ulonglong *)(auStack_3b + (uVar8 - 8));
      uVar6 = 0;
      do {
        uVar1 = *(ulonglong *)(auStack_3b + (uVar6 - 8));
        uVar17 = (undefined1)(uVar1 >> 0x38);
        auVar15._8_6_ = 0;
        auVar15._0_8_ = uVar1;
        auVar15[0xe] = uVar17;
        auVar15[0xf] = uVar17;
        uVar17 = (undefined1)(uVar1 >> 0x30);
        auVar14._14_2_ = auVar15._14_2_;
        auVar14._8_5_ = 0;
        auVar14._0_8_ = uVar1;
        auVar14[0xd] = uVar17;
        auVar13._13_3_ = auVar14._13_3_;
        auVar13._8_4_ = 0;
        auVar13._0_8_ = uVar1;
        auVar13[0xc] = uVar17;
        uVar17 = (undefined1)(uVar1 >> 0x28);
        auVar12._12_4_ = auVar13._12_4_;
        auVar12._8_3_ = 0;
        auVar12._0_8_ = uVar1;
        auVar12[0xb] = uVar17;
        auVar11._11_5_ = auVar12._11_5_;
        auVar11._8_2_ = 0;
        auVar11._0_8_ = uVar1;
        auVar11[10] = uVar17;
        uVar17 = (undefined1)(uVar1 >> 0x20);
        auVar10._10_6_ = auVar11._10_6_;
        auVar10[8] = 0;
        auVar10._0_8_ = uVar1;
        auVar10[9] = uVar17;
        auVar26._9_7_ = auVar10._9_7_;
        auVar26[8] = uVar17;
        auVar26._0_8_ = uVar1;
        uVar17 = (undefined1)(uVar1 >> 0x18);
        auVar16._8_8_ = auVar26._8_8_;
        auVar16[7] = uVar17;
        auVar16[6] = uVar17;
        uVar17 = (undefined1)(uVar1 >> 0x10);
        auVar16[5] = uVar17;
        auVar16[4] = uVar17;
        uVar17 = (undefined1)(uVar1 >> 8);
        auVar16[3] = uVar17;
        auVar16[2] = uVar17;
        auVar16[0] = (undefined1)uVar1;
        auVar16[1] = auVar16[0];
        uVar1 = *(ulonglong *)(auStack_3b + uVar6);
        uVar17 = (undefined1)(uVar1 >> 0x38);
        auVar25._8_6_ = 0;
        auVar25._0_8_ = uVar1;
        auVar25[0xe] = uVar17;
        auVar25[0xf] = uVar17;
        uVar17 = (undefined1)(uVar1 >> 0x30);
        auVar24._14_2_ = auVar25._14_2_;
        auVar24._8_5_ = 0;
        auVar24._0_8_ = uVar1;
        auVar24[0xd] = uVar17;
        auVar23._13_3_ = auVar24._13_3_;
        auVar23._8_4_ = 0;
        auVar23._0_8_ = uVar1;
        auVar23[0xc] = uVar17;
        uVar17 = (undefined1)(uVar1 >> 0x28);
        auVar22._12_4_ = auVar23._12_4_;
        auVar22._8_3_ = 0;
        auVar22._0_8_ = uVar1;
        auVar22[0xb] = uVar17;
        auVar21._11_5_ = auVar22._11_5_;
        auVar21._8_2_ = 0;
        auVar21._0_8_ = uVar1;
        auVar21[10] = uVar17;
        uVar17 = (undefined1)(uVar1 >> 0x20);
        auVar20._10_6_ = auVar21._10_6_;
        auVar20[8] = 0;
        auVar20._0_8_ = uVar1;
        auVar20[9] = uVar17;
        auVar19._9_7_ = auVar20._9_7_;
        auVar19[8] = uVar17;
        auVar19._0_8_ = uVar1;
        uVar17 = (undefined1)(uVar1 >> 0x18);
        auVar18._8_8_ = auVar19._8_8_;
        auVar18[7] = uVar17;
        auVar18[6] = uVar17;
        uVar17 = (undefined1)(uVar1 >> 0x10);
        auVar18[5] = uVar17;
        auVar18[4] = uVar17;
        uVar17 = (undefined1)(uVar1 >> 8);
        auVar18[3] = uVar17;
        auVar18[2] = uVar17;
        auVar18[0] = (undefined1)uVar1;
        auVar18[1] = auVar18[0];
        auVar16 = psraw(auVar16,8);
        auVar26 = psraw(auVar18,8);
        *(undefined1 (*) [16])(psVar3 + uVar6) = auVar16;
        *(undefined1 (*) [16])(psVar3 + uVar6 + 8) = auVar26;
        uVar6 = uVar6 + 0x10;
      } while (uVar8 != uVar6);
      psVar3 = psVar5;
      if (uVar9 == uVar8) goto LAB_14000d163;
    }
    do {
      *psVar5 = (short)(char)(byte)*puVar7;
      psVar5 = psVar5 + 1;
      puVar7 = (ulonglong *)((longlong)puVar7 + 1);
      psVar3 = psVar5;
    } while (puVar7 != puVar2);
  }
LAB_14000d163:
  *psVar3 = 0;
  return param_1;
}

