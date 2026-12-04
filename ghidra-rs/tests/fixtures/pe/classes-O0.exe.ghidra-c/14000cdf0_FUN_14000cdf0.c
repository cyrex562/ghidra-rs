
void FUN_14000cdf0(ulonglong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  bool bVar8;
  
  if (0x7ffffffffffffff5 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_14000cec0(param_1,param_2,param_3,param_4);
  }
  uVar6 = 10;
  if ((*param_1 & 1) != 0) {
    uVar6 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  if (uVar6 < param_2) {
    uVar4 = (param_2 & 0x7ffffffffffffffc) + 4;
    uVar7 = 0xe;
    if (uVar4 != 0xc) {
      uVar7 = uVar4;
    }
    puVar3 = (undefined8 *)FUN_140007640(uVar7 * 2,uVar4,uVar6,param_4);
    bVar1 = (byte)*param_1;
    bVar8 = (bVar1 & 1) != 0;
    uVar6 = (ulonglong)(bVar1 >> 1);
    if (bVar8) {
      uVar6 = param_1[1];
    }
    puVar2 = (undefined8 *)param_1[2];
    puVar5 = (undefined8 *)((longlong)param_1 + 2);
    if (bVar8) {
      puVar5 = puVar2;
    }
    FUN_140012980(puVar3,puVar5,uVar6 * 2 + 2);
    if ((bVar1 & 1) != 0) {
      FUN_140007720(puVar2);
    }
    *param_1 = uVar7 | 1;
    param_1[1] = uVar6;
    param_1[2] = (ulonglong)puVar3;
  }
  return;
}

