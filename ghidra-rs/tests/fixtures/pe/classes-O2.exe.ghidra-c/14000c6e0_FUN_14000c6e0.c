
ulonglong *
FUN_14000c6e0(ulonglong *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  byte *pbVar1;
  ulonglong uVar2;
  byte *pbVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  byte local_33 [11];
  
  pbVar3 = local_33;
  pbVar1 = FUN_14000e160(local_33,(uint)param_2);
  uVar5 = (longlong)pbVar1 - (longlong)local_33;
  if (0xfffffffffffffff6 < uVar5) {
                    /* WARNING: Subroutine does not return */
    FUN_140007db0(pbVar3,param_2,param_3,param_4);
  }
  if (uVar5 < 0x17) {
    *(char *)param_1 = (char)uVar5 * '\x02';
    puVar4 = (undefined8 *)((longlong)param_1 + 1);
  }
  else {
    uVar2 = (uVar5 & 0xfffffffffffffff8) + 8;
    uVar6 = 0x1a;
    if (uVar2 != 0x18) {
      uVar6 = uVar2;
    }
    puVar4 = (undefined8 *)FUN_140004c30(uVar6,param_2,param_3,param_4);
    *param_1 = uVar6 | 1;
    param_1[1] = uVar5;
    param_1[2] = (ulonglong)puVar4;
  }
  FUN_140010230(puVar4,(undefined8 *)local_33,uVar5);
  *(undefined1 *)((longlong)puVar4 + uVar5) = 0;
  return param_1;
}

