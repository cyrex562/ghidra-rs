
ulonglong * FUN_14000c820(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined8 param_4)

{
  byte *pbVar1;
  ulonglong uVar2;
  char *pcVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  uint uVar6;
  int iVar7;
  ulonglong uVar8;
  byte local_48 [32];
  
  if (param_2 >> 0x20 == 0) {
    pcVar3 = (char *)local_48;
    pbVar1 = FUN_14000e160((byte *)pcVar3,(uint)param_2);
  }
  else {
    if (param_2 >> 10 < 0x9502f9) {
      pbVar1 = local_48;
    }
    else {
      pbVar1 = FUN_14000e160(local_48,(uint)(param_2 / 10000000000));
      param_2 = param_2 % 10000000000;
    }
    pcVar3 = 
    "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
    ;
    param_4 = 0xabcc77118461cefd;
    *(undefined2 *)pbVar1 =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (param_2 / 100000000) * 2);
    uVar5 = param_2 % 100000000;
    *(undefined2 *)(pbVar1 + 2) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (uVar5 / 1000000) * 2);
    uVar6 = (int)uVar5 + (int)(uVar5 / 1000000) * -1000000;
    uVar5 = (ulonglong)uVar6 * 0x68db9;
    *(undefined2 *)(pbVar1 + 4) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (uVar5 >> 0x20) * 2);
    iVar7 = uVar6 + (int)(uVar5 >> 0x20) * -10000;
    uVar6 = (uint)(iVar7 * 0x147b) >> 0x13;
    param_2 = (ulonglong)
              *(ushort *)
               (
               "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
               + (ulonglong)uVar6 * 2);
    *(ushort *)(pbVar1 + 6) =
         *(ushort *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (ulonglong)uVar6 * 2);
    param_3 = (ulonglong)(iVar7 + uVar6 * -100);
    *(undefined2 *)(pbVar1 + 8) =
         *(undefined2 *)
          (
          "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
          + (param_3 & 0xffff) * 2);
    pbVar1 = pbVar1 + 10;
  }
  uVar5 = (longlong)pbVar1 - (longlong)local_48;
  if (0xfffffffffffffff6 < uVar5) {
                    /* WARNING: Subroutine does not return */
    FUN_140007db0(pcVar3,param_2,param_3,param_4);
  }
  if (uVar5 < 0x17) {
    *(char *)param_1 = (char)uVar5 * '\x02';
    puVar4 = (undefined8 *)((longlong)param_1 + 1);
  }
  else {
    uVar2 = (uVar5 & 0xfffffffffffffff8) + 8;
    uVar8 = 0x1a;
    if (uVar2 != 0x18) {
      uVar8 = uVar2;
    }
    puVar4 = (undefined8 *)FUN_140004c30(uVar8,param_2,param_3,param_4);
    *param_1 = uVar8 | 1;
    param_1[1] = uVar5;
    param_1[2] = (ulonglong)puVar4;
  }
  FUN_140010230(puVar4,(undefined8 *)local_48,uVar5);
  *(undefined1 *)((longlong)puVar4 + uVar5) = 0;
  return param_1;
}

