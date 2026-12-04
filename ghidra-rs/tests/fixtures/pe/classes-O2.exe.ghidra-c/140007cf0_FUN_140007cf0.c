
void FUN_140007cf0(ulonglong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined8 *puVar6;
  bool bVar7;
  
  if (0xfffffffffffffff6 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140007db0(param_1,param_2,param_3,param_4);
  }
  uVar4 = 0x16;
  if ((*param_1 & 1) != 0) {
    uVar4 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  if (uVar4 < param_2) {
    uVar5 = (param_2 & 0xfffffffffffffff8) + 8;
    uVar4 = 0x1a;
    if (uVar5 != 0x18) {
      uVar4 = uVar5;
    }
    puVar3 = (undefined8 *)FUN_140004c30(uVar4,uVar5,param_3,param_4);
    bVar1 = (byte)*param_1;
    bVar7 = (bVar1 & 1) != 0;
    uVar5 = (ulonglong)(bVar1 >> 1);
    if (bVar7) {
      uVar5 = param_1[1];
    }
    puVar2 = (undefined8 *)param_1[2];
    puVar6 = (undefined8 *)((longlong)param_1 + 1);
    if (bVar7) {
      puVar6 = puVar2;
    }
    FUN_14000ff70(puVar3,puVar6,uVar5 + 1);
    if ((bVar1 & 1) != 0) {
      FUN_140004d10(puVar2);
    }
    *param_1 = uVar4 | 1;
    param_1[1] = uVar5;
    param_1[2] = (ulonglong)puVar3;
  }
  return;
}

