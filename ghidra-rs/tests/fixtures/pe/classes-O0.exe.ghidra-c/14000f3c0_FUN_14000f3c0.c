
ulonglong * FUN_14000f3c0(ulonglong *param_1,ulonglong param_2,undefined8 param_3,ulonglong param_4)

{
  ulonglong uVar1;
  int iVar2;
  byte *pbVar3;
  ulonglong uVar4;
  short *psVar5;
  short *psVar6;
  uint uVar7;
  byte *pbVar8;
  undefined1 *puVar9;
  ulonglong uVar10;
  uint uVar11;
  ulonglong uVar12;
  undefined1 uVar20;
  undefined1 auVar18 [16];
  undefined1 auVar17 [16];
  undefined1 auVar16 [16];
  undefined1 auVar15 [16];
  undefined1 auVar14 [16];
  undefined1 auVar13 [16];
  undefined1 auVar19 [16];
  undefined1 auVar28 [16];
  undefined1 auVar27 [16];
  undefined1 auVar26 [16];
  undefined1 auVar25 [16];
  undefined1 auVar24 [16];
  undefined1 auVar23 [16];
  undefined1 auVar22 [16];
  undefined1 auVar21 [16];
  undefined1 auVar29 [16];
  undefined8 local_3b;
  undefined1 auStack_33 [3];
  
  pbVar3 = auStack_33 + 3;
  if ((int)param_2 < 0) {
    pbVar8 = (byte *)((longlong)&local_3b + 1);
    local_3b._0_1_ = 0x2d;
    param_2 = (ulonglong)(uint)-(int)param_2;
  }
  else {
    pbVar8 = (byte *)&local_3b;
  }
  puVar9 = auStack_33 + (3 - (longlong)pbVar8);
  uVar7 = (uint)param_2;
  if ((longlong)puVar9 < 10) {
    iVar2 = 0x1f;
    if ((uVar7 | 1) != 0) {
      for (; (uVar7 | 1) >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    uVar11 = iVar2 * 0x4d1 + 0x4d1U >> 0xc;
    param_4 = (ulonglong)
              ((uVar11 - (uVar7 < *(uint *)(&DAT_140059d40 + (ulonglong)uVar11 * 4))) + 1);
    if ((longlong)param_4 <= (longlong)puVar9) goto LAB_14000f42d;
  }
  else {
LAB_14000f42d:
    pbVar3 = FUN_140010b70(pbVar8,uVar7);
  }
  pbVar8 = (byte *)&local_3b;
  uVar4 = (longlong)pbVar3 - (longlong)pbVar8;
  if (0x7ffffffffffffff5 < uVar4) {
                    /* WARNING: Subroutine does not return */
    FUN_14000cec0(0x7ffffffffffffff5,param_2,puVar9,param_4);
  }
  if (uVar4 < 0xb) {
    *(char *)param_1 = (char)uVar4 * '\x02';
    psVar5 = (short *)((longlong)param_1 + 2);
  }
  else {
    uVar12 = (uVar4 & 0x7ffffffffffffffc) + 4;
    uVar10 = 0xe;
    if (uVar12 != 0xc) {
      uVar10 = uVar12;
    }
    psVar5 = (short *)FUN_140007640(uVar10 * 2,param_2,puVar9,param_4);
    *param_1 = uVar10 | 1;
    param_1[1] = uVar4;
    param_1[2] = (ulonglong)psVar5;
  }
  if (pbVar8 != pbVar3) {
    uVar4 = (longlong)pbVar3 - (longlong)pbVar8;
    if (uVar4 < 0x10) {
      psVar6 = psVar5;
    }
    else {
      uVar10 = uVar4 & 0xfffffffffffffff0;
      psVar6 = psVar5 + uVar10;
      pbVar8 = auStack_33 + (uVar10 - 8);
      uVar12 = 0;
      do {
        uVar1 = *(ulonglong *)(auStack_33 + (uVar12 - 8));
        uVar20 = (undefined1)(uVar1 >> 0x38);
        auVar18._8_6_ = 0;
        auVar18._0_8_ = uVar1;
        auVar18[0xe] = uVar20;
        auVar18[0xf] = uVar20;
        uVar20 = (undefined1)(uVar1 >> 0x30);
        auVar17._14_2_ = auVar18._14_2_;
        auVar17._8_5_ = 0;
        auVar17._0_8_ = uVar1;
        auVar17[0xd] = uVar20;
        auVar16._13_3_ = auVar17._13_3_;
        auVar16._8_4_ = 0;
        auVar16._0_8_ = uVar1;
        auVar16[0xc] = uVar20;
        uVar20 = (undefined1)(uVar1 >> 0x28);
        auVar15._12_4_ = auVar16._12_4_;
        auVar15._8_3_ = 0;
        auVar15._0_8_ = uVar1;
        auVar15[0xb] = uVar20;
        auVar14._11_5_ = auVar15._11_5_;
        auVar14._8_2_ = 0;
        auVar14._0_8_ = uVar1;
        auVar14[10] = uVar20;
        uVar20 = (undefined1)(uVar1 >> 0x20);
        auVar13._10_6_ = auVar14._10_6_;
        auVar13[8] = 0;
        auVar13._0_8_ = uVar1;
        auVar13[9] = uVar20;
        auVar29._9_7_ = auVar13._9_7_;
        auVar29[8] = uVar20;
        auVar29._0_8_ = uVar1;
        uVar20 = (undefined1)(uVar1 >> 0x18);
        auVar19._8_8_ = auVar29._8_8_;
        auVar19[7] = uVar20;
        auVar19[6] = uVar20;
        uVar20 = (undefined1)(uVar1 >> 0x10);
        auVar19[5] = uVar20;
        auVar19[4] = uVar20;
        uVar20 = (undefined1)(uVar1 >> 8);
        auVar19[3] = uVar20;
        auVar19[2] = uVar20;
        auVar19[0] = (undefined1)uVar1;
        auVar19[1] = auVar19[0];
        uVar1 = *(ulonglong *)(auStack_33 + uVar12);
        uVar20 = (undefined1)(uVar1 >> 0x38);
        auVar28._8_6_ = 0;
        auVar28._0_8_ = uVar1;
        auVar28[0xe] = uVar20;
        auVar28[0xf] = uVar20;
        uVar20 = (undefined1)(uVar1 >> 0x30);
        auVar27._14_2_ = auVar28._14_2_;
        auVar27._8_5_ = 0;
        auVar27._0_8_ = uVar1;
        auVar27[0xd] = uVar20;
        auVar26._13_3_ = auVar27._13_3_;
        auVar26._8_4_ = 0;
        auVar26._0_8_ = uVar1;
        auVar26[0xc] = uVar20;
        uVar20 = (undefined1)(uVar1 >> 0x28);
        auVar25._12_4_ = auVar26._12_4_;
        auVar25._8_3_ = 0;
        auVar25._0_8_ = uVar1;
        auVar25[0xb] = uVar20;
        auVar24._11_5_ = auVar25._11_5_;
        auVar24._8_2_ = 0;
        auVar24._0_8_ = uVar1;
        auVar24[10] = uVar20;
        uVar20 = (undefined1)(uVar1 >> 0x20);
        auVar23._10_6_ = auVar24._10_6_;
        auVar23[8] = 0;
        auVar23._0_8_ = uVar1;
        auVar23[9] = uVar20;
        auVar22._9_7_ = auVar23._9_7_;
        auVar22[8] = uVar20;
        auVar22._0_8_ = uVar1;
        uVar20 = (undefined1)(uVar1 >> 0x18);
        auVar21._8_8_ = auVar22._8_8_;
        auVar21[7] = uVar20;
        auVar21[6] = uVar20;
        uVar20 = (undefined1)(uVar1 >> 0x10);
        auVar21[5] = uVar20;
        auVar21[4] = uVar20;
        uVar20 = (undefined1)(uVar1 >> 8);
        auVar21[3] = uVar20;
        auVar21[2] = uVar20;
        auVar21[0] = (undefined1)uVar1;
        auVar21[1] = auVar21[0];
        auVar19 = psraw(auVar19,8);
        auVar29 = psraw(auVar21,8);
        *(undefined1 (*) [16])(psVar5 + uVar12) = auVar19;
        *(undefined1 (*) [16])(psVar5 + uVar12 + 8) = auVar29;
        uVar12 = uVar12 + 0x10;
      } while (uVar10 != uVar12);
      psVar5 = psVar6;
      if (uVar4 == uVar10) goto LAB_14000f523;
    }
    do {
      *psVar6 = (short)(char)*pbVar8;
      psVar6 = psVar6 + 1;
      pbVar8 = pbVar8 + 1;
      psVar5 = psVar6;
    } while (pbVar8 != pbVar3);
  }
LAB_14000f523:
  *psVar5 = 0;
  return param_1;
}

