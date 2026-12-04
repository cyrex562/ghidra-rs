
ulonglong *
FUN_140007970(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined8 *param_4,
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
    uVar5 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar5 = param_1[1];
  }
  uVar9 = uVar5 - param_2;
  if (uVar5 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140006930(param_1,param_2,param_3,param_4);
  }
  uVar8 = param_3;
  if (uVar9 < param_3) {
    uVar8 = uVar9;
  }
  lVar3 = 0x16;
  if ((bVar2 & 1) != 0) {
    lVar3 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar8 - uVar5) + lVar3 < param_5) {
    FUN_140007060(param_1,lVar3,((uVar5 + param_5) - uVar8) - lVar3,uVar5,param_2,uVar8,param_5,
                  param_4);
    return param_1;
  }
  if ((*param_1 & 1) == 0) {
    uVar7 = (longlong)param_1 + 1;
    if (param_5 != uVar8) goto LAB_140007a16;
LAB_140007a50:
    uVar8 = param_5;
  }
  else {
    uVar7 = param_1[2];
    if (param_5 == uVar8) goto LAB_140007a50;
LAB_140007a16:
    if (param_3 < uVar9) {
      uVar9 = uVar9 - uVar8;
      puVar1 = (undefined8 *)(param_2 + uVar7);
      uVar6 = param_5 - uVar8;
      if (param_5 < uVar8) {
        FUN_14000ff70(puVar1,param_4,param_5);
        puVar4 = (undefined8 *)((longlong)puVar1 + param_5);
        param_4 = (undefined8 *)((longlong)puVar1 + uVar8);
        goto LAB_140007a5f;
      }
      if (param_4 < (undefined8 *)(uVar5 + uVar7) &&
          (undefined8 *)((longlong)puVar1 + 1U) <= param_4) {
        if ((undefined8 *)((longlong)puVar1 + uVar8) <= param_4) {
          param_4 = (undefined8 *)((longlong)param_4 + uVar6);
          goto LAB_140007ae9;
        }
        FUN_14000ff70(puVar1,param_4,uVar8);
        param_2 = param_2 + uVar8;
        local_48 = (undefined8 *)((longlong)param_4 + param_5);
        uVar8 = 0;
        param_5 = uVar6;
      }
      else {
LAB_140007ae9:
        local_48 = param_4;
      }
      FUN_14000ff70((undefined8 *)(param_2 + uVar7 + param_5),
                    (undefined8 *)(param_2 + uVar7 + uVar8),uVar9);
      param_4 = local_48;
    }
  }
  puVar4 = (undefined8 *)(param_2 + uVar7);
  uVar9 = param_5;
LAB_140007a5f:
  FUN_14000ff70(puVar4,param_4,uVar9);
  uVar5 = (param_5 - uVar8) + uVar5;
  if ((*param_1 & 1) == 0) {
    *(char *)param_1 = (char)uVar5 * '\x02';
  }
  else {
    param_1[1] = uVar5;
  }
  *(undefined1 *)(uVar7 + uVar5) = 0;
  return param_1;
}

