
ulonglong *
FUN_14000c830(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined8 *param_4,
             ulonglong param_5)

{
  undefined8 *puVar1;
  byte bVar2;
  longlong lVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined8 *local_48;
  
  bVar2 = (byte)*param_1;
  if ((bVar2 & 1) == 0) {
    uVar9 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar9 = param_1[1];
  }
  uVar5 = uVar9 - param_2;
  if (uVar9 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_14000b9a0(param_1,param_2,param_3,param_4);
  }
  uVar8 = param_3;
  if (uVar5 < param_3) {
    uVar8 = uVar5;
  }
  lVar3 = 10;
  if ((bVar2 & 1) != 0) {
    lVar3 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar8 - uVar9) + lVar3 < param_5) {
    FUN_14000c040(param_1,lVar3,((uVar9 + param_5) - uVar8) - lVar3,uVar9,param_2,uVar8,param_5,
                  param_4);
    return param_1;
  }
  if ((*param_1 & 1) == 0) {
    uVar7 = (longlong)param_1 + 2;
    if (param_5 != uVar8) goto LAB_14000c8d6;
LAB_14000c912:
    uVar8 = param_5;
  }
  else {
    uVar7 = param_1[2];
    if (param_5 == uVar8) goto LAB_14000c912;
LAB_14000c8d6:
    if (param_3 < uVar5) {
      uVar5 = uVar5 - uVar8;
      puVar1 = (undefined8 *)(uVar7 + param_2 * 2);
      uVar6 = param_5 - uVar8;
      if (param_5 < uVar8) {
        FUN_140012980(puVar1,param_4,param_5 * 2);
        puVar4 = (undefined8 *)((longlong)puVar1 + param_5 * 2);
        param_4 = (undefined8 *)((longlong)puVar1 + uVar8 * 2);
        goto LAB_14000c920;
      }
      if (param_4 < (undefined8 *)(uVar7 + uVar9 * 2) &&
          (undefined8 *)((longlong)puVar1 + 2U) <= param_4) {
        if ((undefined8 *)((longlong)puVar1 + uVar8 * 2) <= param_4) {
          param_4 = (undefined8 *)((longlong)param_4 + uVar6 * 2);
          goto LAB_14000c9b2;
        }
        FUN_140012980(puVar1,param_4,uVar8 * 2);
        param_2 = param_2 + uVar8;
        local_48 = (undefined8 *)((longlong)param_4 + param_5 * 2);
        uVar8 = 0;
        param_5 = uVar6;
      }
      else {
LAB_14000c9b2:
        local_48 = param_4;
      }
      lVar3 = uVar7 + param_2 * 2;
      FUN_140012980((undefined8 *)(lVar3 + param_5 * 2),(undefined8 *)(lVar3 + uVar8 * 2),uVar5 * 2)
      ;
      param_4 = local_48;
    }
  }
  puVar4 = (undefined8 *)(uVar7 + param_2 * 2);
  uVar5 = param_5;
LAB_14000c920:
  FUN_140012980(puVar4,param_4,uVar5 * 2);
  uVar9 = (param_5 - uVar8) + uVar9;
  if ((*param_1 & 1) == 0) {
    *(char *)param_1 = (char)uVar9 * '\x02';
  }
  else {
    param_1[1] = uVar9;
  }
  *(undefined2 *)(uVar7 + uVar9 * 2) = 0;
  return param_1;
}

