
ulonglong * FUN_14000d180(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined8 param_4)

{
  ulonglong *puVar1;
  ulonglong uVar2;
  short *psVar3;
  char *pcVar4;
  short *psVar5;
  ulonglong uVar6;
  ulonglong *puVar7;
  uint uVar8;
  int iVar9;
  longlong lVar10;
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
  ulonglong local_48 [3];
  
  if (param_2 >> 0x20 == 0) {
    pcVar4 = (char *)local_48;
    puVar1 = (ulonglong *)FUN_14000e160((byte *)pcVar4,(uint)param_2);
  }
  else {
    if (param_2 >> 10 < 0x9502f9) {
      puVar1 = local_48;
    }
    else {
      puVar1 = (ulonglong *)FUN_14000e160((byte *)local_48,(uint)(param_2 / 10000000000));
      param_2 = param_2 % 10000000000;
    }
    pcVar4 = 
    "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
    ;
    param_4 = 0xabcc77118461cefd;
    *(undefined2 *)puVar1 =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (param_2 / 100000000) * 2);
    uVar11 = param_2 % 100000000;
    *(undefined2 *)((longlong)puVar1 + 2) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (uVar11 / 1000000) * 2);
    uVar8 = (int)uVar11 + (int)(uVar11 / 1000000) * -1000000;
    uVar11 = (ulonglong)uVar8 * 0x68db9;
    *(undefined2 *)((longlong)puVar1 + 4) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (uVar11 >> 0x20) * 2);
    iVar9 = uVar8 + (int)(uVar11 >> 0x20) * -10000;
    uVar8 = (uint)(iVar9 * 0x147b) >> 0x13;
    param_2 = (ulonglong)
              *(ushort *)
               (
               "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
               + (ulonglong)uVar8 * 2);
    *(ushort *)((longlong)puVar1 + 6) =
         *(ushort *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (ulonglong)uVar8 * 2);
    param_3 = (ulonglong)(iVar9 + uVar8 * -100);
    *(undefined2 *)(puVar1 + 1) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (param_3 & 0xffff) * 2);
    puVar1 = (ulonglong *)((longlong)puVar1 + 10);
  }
  puVar7 = local_48;
  uVar11 = (longlong)puVar1 - (longlong)puVar7;
  if (0x7ffffffffffffff5 < uVar11) {
                    /* WARNING: Subroutine does not return */
    FUN_14000a4b0(pcVar4,param_2,param_3,param_4);
  }
  if (uVar11 < 0xb) {
    *(char *)param_1 = (char)uVar11 * '\x02';
    psVar3 = (short *)((longlong)param_1 + 2);
  }
  else {
    uVar2 = (uVar11 & 0x7ffffffffffffffc) + 4;
    uVar6 = 0xe;
    if (uVar2 != 0xc) {
      uVar6 = uVar2;
    }
    psVar3 = (short *)FUN_140004c30(uVar6 * 2,param_2,param_3,param_4);
    *param_1 = uVar6 | 1;
    param_1[1] = uVar11;
    param_1[2] = (ulonglong)psVar3;
  }
  if (puVar7 != puVar1) {
    if (uVar11 < 0x10) {
      psVar5 = psVar3;
    }
    else {
      uVar6 = (ulonglong)((uint)puVar1 & 0xf);
      lVar12 = uVar11 - uVar6;
      psVar5 = psVar3 + lVar12;
      puVar7 = (ulonglong *)((longlong)local_48 + lVar12);
      lVar10 = 0;
      do {
        uVar11 = *(ulonglong *)((longlong)local_48 + lVar10);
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
        uVar11 = *(ulonglong *)((longlong)local_48 + lVar10 + 8);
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
        *(undefined1 (*) [16])(psVar3 + lVar10) = auVar19;
        *(undefined1 (*) [16])(psVar3 + lVar10 + 8) = auVar29;
        lVar10 = lVar10 + 0x10;
      } while (lVar12 != lVar10);
      psVar3 = psVar5;
      if (uVar6 == 0) goto LAB_14000d373;
    }
    do {
      *psVar5 = (short)(char)(byte)*puVar7;
      psVar5 = psVar5 + 1;
      puVar7 = (ulonglong *)((longlong)puVar7 + 1);
      psVar3 = psVar5;
    } while (puVar7 != puVar1);
  }
LAB_14000d373:
  *psVar3 = 0;
  return param_1;
}

