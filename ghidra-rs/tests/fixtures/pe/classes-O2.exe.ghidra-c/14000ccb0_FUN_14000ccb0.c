
ulonglong * FUN_14000ccb0(ulonglong *param_1,ulonglong param_2,char *param_3,undefined *param_4)

{
  longlong lVar1;
  byte *pbVar2;
  byte *pbVar3;
  ulonglong uVar4;
  short *psVar5;
  short *psVar6;
  ulonglong uVar7;
  byte *pbVar8;
  uint uVar9;
  int iVar10;
  ulonglong uVar11;
  longlong lVar12;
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
  undefined8 local_48;
  ulonglong uStack_40;
  byte abStack_34 [4];
  
  if ((longlong)param_2 < 0) {
    pbVar3 = (byte *)((longlong)&local_48 + 1);
    local_48._0_1_ = 0x2d;
    param_2 = -param_2;
  }
  else {
    pbVar3 = (byte *)&local_48;
  }
  lVar1 = (longlong)abStack_34 - (longlong)pbVar3;
  if (lVar1 < 0x14) {
    lVar12 = 0x3f;
    if ((param_2 | 1) != 0) {
      for (; (param_2 | 1) >> lVar12 == 0; lVar12 = lVar12 + -1) {
      }
    }
    uVar9 = (int)lVar12 * 0x4d1 + 0x4d1U >> 0xc;
    param_4 = &DAT_140056de0;
    param_3 = (char *)(ulonglong)
                      ((uVar9 - (param_2 < *(ulonglong *)(&DAT_140056de0 + (ulonglong)uVar9 * 8))) +
                      1);
    pbVar2 = abStack_34;
    if ((longlong)param_3 <= lVar1) goto LAB_14000cd23;
  }
  else {
LAB_14000cd23:
    if (param_2 >> 0x20 == 0) {
      pbVar2 = FUN_14000e160(pbVar3,(uint)param_2);
    }
    else {
      if (0x9502f8 < param_2 >> 10) {
        pbVar3 = FUN_14000e160(pbVar3,(uint)(param_2 / 10000000000));
        param_2 = param_2 % 10000000000;
      }
      param_3 = 
      "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
      ;
      *(undefined2 *)pbVar3 =
           *(undefined2 *)
            (
            "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
            + (param_2 / 100000000) * 2);
      uVar11 = param_2 % 100000000;
      *(undefined2 *)(pbVar3 + 2) =
           *(undefined2 *)
            (
            "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
            + (uVar11 / 1000000) * 2);
      uVar9 = (int)uVar11 + (int)(uVar11 / 1000000) * -1000000;
      uVar11 = (ulonglong)uVar9 * 0x68db9;
      *(undefined2 *)(pbVar3 + 4) =
           *(undefined2 *)
            (
            "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
            + (uVar11 >> 0x20) * 2);
      iVar10 = uVar9 + (int)(uVar11 >> 0x20) * -10000;
      uVar9 = (uint)(iVar10 * 0x147b) >> 0x13;
      param_2 = (ulonglong)
                *(ushort *)
                 (
                 "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
                 + (ulonglong)uVar9 * 2);
      *(ushort *)(pbVar3 + 6) =
           *(ushort *)
            (
            "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
            + (ulonglong)uVar9 * 2);
      param_4 = (undefined *)(ulonglong)(iVar10 + uVar9 * -100);
      *(undefined2 *)(pbVar3 + 8) =
           *(undefined2 *)
            (
            "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
            + ((ulonglong)param_4 & 0xffff) * 2);
      pbVar3 = pbVar3 + 10;
      pbVar2 = pbVar3;
    }
  }
  pbVar8 = (byte *)&local_48;
  uVar11 = (longlong)pbVar2 - (longlong)pbVar8;
  if (0x7ffffffffffffff5 < uVar11) {
                    /* WARNING: Subroutine does not return */
    FUN_14000a4b0(pbVar3,param_2,param_3,param_4);
  }
  if (uVar11 < 0xb) {
    *(char *)param_1 = (char)uVar11 * '\x02';
    psVar5 = (short *)((longlong)param_1 + 2);
  }
  else {
    uVar4 = (uVar11 & 0x7ffffffffffffffc) + 4;
    uVar7 = 0xe;
    if (uVar4 != 0xc) {
      uVar7 = uVar4;
    }
    psVar5 = (short *)FUN_140004c30(uVar7 * 2,param_2,param_3,param_4);
    *param_1 = uVar7 | 1;
    param_1[1] = uVar11;
    param_1[2] = (ulonglong)psVar5;
  }
  if (pbVar8 != pbVar2) {
    if (uVar11 < 0x10) {
      psVar6 = psVar5;
    }
    else {
      uVar7 = (ulonglong)((uint)pbVar2 & 0xf);
      lVar12 = uVar11 - uVar7;
      psVar6 = psVar5 + lVar12;
      pbVar8 = abStack_34 + lVar12 + -0x14;
      lVar1 = 0;
      do {
        uVar11 = *(ulonglong *)(abStack_34 + lVar1 + -0x14);
        uVar20 = (undefined1)(uVar11 >> 0x38);
        auVar18._8_6_ = 0;
        auVar18._0_8_ = uVar11;
        auVar18[0xe] = uVar20;
        auVar18[0xf] = uVar20;
        uVar20 = (undefined1)(uVar11 >> 0x30);
        auVar17._14_2_ = auVar18._14_2_;
        auVar17._8_5_ = 0;
        auVar17._0_8_ = uVar11;
        auVar17[0xd] = uVar20;
        auVar16._13_3_ = auVar17._13_3_;
        auVar16._8_4_ = 0;
        auVar16._0_8_ = uVar11;
        auVar16[0xc] = uVar20;
        uVar20 = (undefined1)(uVar11 >> 0x28);
        auVar15._12_4_ = auVar16._12_4_;
        auVar15._8_3_ = 0;
        auVar15._0_8_ = uVar11;
        auVar15[0xb] = uVar20;
        auVar14._11_5_ = auVar15._11_5_;
        auVar14._8_2_ = 0;
        auVar14._0_8_ = uVar11;
        auVar14[10] = uVar20;
        uVar20 = (undefined1)(uVar11 >> 0x20);
        auVar13._10_6_ = auVar14._10_6_;
        auVar13[8] = 0;
        auVar13._0_8_ = uVar11;
        auVar13[9] = uVar20;
        auVar29._9_7_ = auVar13._9_7_;
        auVar29[8] = uVar20;
        auVar29._0_8_ = uVar11;
        uVar20 = (undefined1)(uVar11 >> 0x18);
        auVar19._8_8_ = auVar29._8_8_;
        auVar19[7] = uVar20;
        auVar19[6] = uVar20;
        uVar20 = (undefined1)(uVar11 >> 0x10);
        auVar19[5] = uVar20;
        auVar19[4] = uVar20;
        uVar20 = (undefined1)(uVar11 >> 8);
        auVar19[3] = uVar20;
        auVar19[2] = uVar20;
        auVar19[0] = (undefined1)uVar11;
        auVar19[1] = auVar19[0];
        uVar11 = *(ulonglong *)(abStack_34 + lVar1 + -0xc);
        uVar20 = (undefined1)(uVar11 >> 0x38);
        auVar28._8_6_ = 0;
        auVar28._0_8_ = uVar11;
        auVar28[0xe] = uVar20;
        auVar28[0xf] = uVar20;
        uVar20 = (undefined1)(uVar11 >> 0x30);
        auVar27._14_2_ = auVar28._14_2_;
        auVar27._8_5_ = 0;
        auVar27._0_8_ = uVar11;
        auVar27[0xd] = uVar20;
        auVar26._13_3_ = auVar27._13_3_;
        auVar26._8_4_ = 0;
        auVar26._0_8_ = uVar11;
        auVar26[0xc] = uVar20;
        uVar20 = (undefined1)(uVar11 >> 0x28);
        auVar25._12_4_ = auVar26._12_4_;
        auVar25._8_3_ = 0;
        auVar25._0_8_ = uVar11;
        auVar25[0xb] = uVar20;
        auVar24._11_5_ = auVar25._11_5_;
        auVar24._8_2_ = 0;
        auVar24._0_8_ = uVar11;
        auVar24[10] = uVar20;
        uVar20 = (undefined1)(uVar11 >> 0x20);
        auVar23._10_6_ = auVar24._10_6_;
        auVar23[8] = 0;
        auVar23._0_8_ = uVar11;
        auVar23[9] = uVar20;
        auVar22._9_7_ = auVar23._9_7_;
        auVar22[8] = uVar20;
        auVar22._0_8_ = uVar11;
        uVar20 = (undefined1)(uVar11 >> 0x18);
        auVar21._8_8_ = auVar22._8_8_;
        auVar21[7] = uVar20;
        auVar21[6] = uVar20;
        uVar20 = (undefined1)(uVar11 >> 0x10);
        auVar21[5] = uVar20;
        auVar21[4] = uVar20;
        uVar20 = (undefined1)(uVar11 >> 8);
        auVar21[3] = uVar20;
        auVar21[2] = uVar20;
        auVar21[0] = (undefined1)uVar11;
        auVar21[1] = auVar21[0];
        auVar19 = psraw(auVar19,8);
        auVar29 = psraw(auVar21,8);
        *(undefined1 (*) [16])(psVar5 + lVar1) = auVar19;
        *(undefined1 (*) [16])(psVar5 + lVar1 + 8) = auVar29;
        lVar1 = lVar1 + 0x10;
      } while (lVar12 != lVar1);
      psVar5 = psVar6;
      if (uVar7 == 0) goto LAB_14000cf03;
    }
    do {
      *psVar6 = (short)(char)*pbVar8;
      psVar6 = psVar6 + 1;
      pbVar8 = pbVar8 + 1;
      psVar5 = psVar6;
    } while (pbVar8 != pbVar2);
  }
LAB_14000cf03:
  *psVar5 = 0;
  return param_1;
}

