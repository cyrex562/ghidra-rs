
/* WARNING: Removing unreachable block (ram,0x00014004d439) */

undefined8 FUN_14004d350(longlong param_1,ulonglong *param_2,undefined8 *param_3,ulonglong param_4)

{
  uint uVar1;
  undefined8 *puVar2;
  int iVar3;
  undefined8 uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  if ((DAT_14011cbb8 != (code *)0x0) && (iVar3 = (*DAT_14011cbb8)(0xc9), iVar3 != 0)) {
    return 0x10a;
  }
  if (param_2[8] != 0) {
    (**(code **)(*(longlong *)param_2[3] + 0x90))((longlong *)param_2[3],0);
    param_2[8] = 0;
  }
  *param_2 = param_4;
  uVar7 = param_3[1];
  param_2[1] = uVar7;
  puVar2 = (undefined8 *)*param_3;
  param_2[3] = (ulonglong)puVar2;
  if (((longlong)uVar7 <=
       (longlong)*(int *)(*(longlong *)(*(longlong *)(param_1 + 0x10) + 0x20) + 0xb8)) &&
     (2 < *(int *)*puVar2)) {
    uVar4 = (**(code **)((int *)*puVar2 + 0x22))(puVar2,0,uVar7,param_2 + 8);
    if ((int)uVar4 != 0) {
      return uVar4;
    }
    if (param_2[8] != 0) {
      return 0;
    }
  }
  uVar1 = *(uint *)(*(longlong *)(param_1 + 0x10) + 0xc);
  uVar7 = *param_2;
  uVar6 = (ulonglong)(int)uVar1;
  if ((uVar7 | uVar6) >> 0x20 == 0) {
    uVar7 = (uVar7 & 0xffffffff) % (ulonglong)uVar1;
  }
  else {
    uVar7 = (longlong)uVar7 % (longlong)uVar6;
  }
  uVar5 = param_2[6];
  uVar4 = 0;
  if (uVar5 == 0) {
    uVar5 = FUN_140002c10(uVar6);
    param_2[6] = uVar5;
    uVar4 = 7;
    if (uVar5 != 0) {
      uVar4 = 0;
    }
    *(uint *)(param_2 + 7) = uVar1;
    if ((int)uVar4 != 0) {
      return uVar4;
    }
  }
  if (uVar7 == 0) {
    return uVar4;
  }
  iVar3 = uVar1 - (int)uVar7;
  if ((longlong)param_2[1] < (longlong)(*param_2 + (longlong)iVar3)) {
    iVar3 = (int)param_2[1] - (int)*param_2;
  }
                    /* WARNING: Could not recover jumptable at 0x00014004d495. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar4 = (**(code **)(*(longlong *)param_2[3] + 0x10))((longlong *)param_2[3],uVar5 + uVar7,iVar3);
  return uVar4;
}

