
ulonglong * FUN_14000c500(ulonglong *param_1,ulonglong param_2,char *param_3,undefined *param_4)

{
  longlong lVar1;
  longlong lVar2;
  byte *pbVar3;
  byte *pbVar4;
  ulonglong uVar5;
  undefined8 *puVar6;
  ulonglong uVar7;
  uint uVar8;
  int iVar9;
  ulonglong uVar10;
  byte local_48;
  byte abStack_47 [19];
  byte local_34 [12];
  
  if ((longlong)param_2 < 0) {
    pbVar4 = abStack_47;
    local_48 = 0x2d;
    param_2 = -param_2;
  }
  else {
    pbVar4 = &local_48;
  }
  lVar2 = (longlong)local_34 - (longlong)pbVar4;
  if (lVar2 < 0x14) {
    lVar1 = 0x3f;
    if ((param_2 | 1) != 0) {
      for (; (param_2 | 1) >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    uVar8 = (int)lVar1 * 0x4d1 + 0x4d1U >> 0xc;
    param_4 = &DAT_140056de0;
    param_3 = (char *)(ulonglong)
                      ((uVar8 - (param_2 < *(ulonglong *)(&DAT_140056de0 + (ulonglong)uVar8 * 8))) +
                      1);
    pbVar3 = local_34;
    if (lVar2 < (longlong)param_3) goto LAB_14000c665;
  }
  if (param_2 >> 0x20 == 0) {
    pbVar3 = FUN_14000e160(pbVar4,(uint)param_2);
  }
  else {
    if (0x9502f8 < param_2 >> 10) {
      pbVar4 = FUN_14000e160(pbVar4,(uint)(param_2 / 10000000000));
      param_2 = param_2 % 10000000000;
    }
    param_3 = 
    "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
    ;
    *(undefined2 *)pbVar4 =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (param_2 / 100000000) * 2);
    uVar7 = param_2 % 100000000;
    *(undefined2 *)(pbVar4 + 2) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (uVar7 / 1000000) * 2);
    uVar8 = (int)uVar7 + (int)(uVar7 / 1000000) * -1000000;
    uVar7 = (ulonglong)uVar8 * 0x68db9;
    *(undefined2 *)(pbVar4 + 4) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (uVar7 >> 0x20) * 2);
    iVar9 = uVar8 + (int)(uVar7 >> 0x20) * -10000;
    uVar8 = (uint)(iVar9 * 0x147b) >> 0x13;
    param_2 = (ulonglong)
              *(ushort *)
               (
               "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
               + (ulonglong)uVar8 * 2);
    *(ushort *)(pbVar4 + 6) =
         *(ushort *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (ulonglong)uVar8 * 2);
    param_4 = (undefined *)(ulonglong)(iVar9 + uVar8 * -100);
    *(undefined2 *)(pbVar4 + 8) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + ((ulonglong)param_4 & 0xffff) * 2);
    pbVar4 = pbVar4 + 10;
    pbVar3 = pbVar4;
  }
LAB_14000c665:
  uVar7 = (longlong)pbVar3 - (longlong)&local_48;
  if (0xfffffffffffffff6 < uVar7) {
                    /* WARNING: Subroutine does not return */
    FUN_140007db0(pbVar4,param_2,param_3,param_4);
  }
  if (uVar7 < 0x17) {
    *(char *)param_1 = (char)uVar7 * '\x02';
    puVar6 = (undefined8 *)((longlong)param_1 + 1);
  }
  else {
    uVar5 = (uVar7 & 0xfffffffffffffff8) + 8;
    uVar10 = 0x1a;
    if (uVar5 != 0x18) {
      uVar10 = uVar5;
    }
    puVar6 = (undefined8 *)FUN_140004c30(uVar10,param_2,param_3,param_4);
    *param_1 = uVar10 | 1;
    param_1[1] = uVar7;
    param_1[2] = (ulonglong)puVar6;
  }
  FUN_140010230(puVar6,(undefined8 *)&local_48,uVar7);
  *(undefined1 *)((longlong)puVar6 + uVar7) = 0;
  return param_1;
}

