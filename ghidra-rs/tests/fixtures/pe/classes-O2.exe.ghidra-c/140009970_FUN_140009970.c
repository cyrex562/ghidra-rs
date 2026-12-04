
ulonglong *
FUN_140009970(ulonglong *param_1,ulonglong param_2,undefined8 *param_3,ulonglong param_4)

{
  undefined8 *puVar1;
  byte bVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  bVar2 = (byte)*param_1;
  if ((bVar2 & 1) == 0) {
    uVar6 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar6 = param_1[1];
  }
  if (uVar6 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140008f90(param_1,param_2,param_3,param_4);
  }
  lVar3 = 10;
  if ((bVar2 & 1) != 0) {
    lVar3 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  if (lVar3 - uVar6 < param_4) {
    FUN_140009630(param_1,lVar3,(uVar6 + param_4) - lVar3,uVar6,param_2,0,param_4,param_3);
  }
  else if (param_4 != 0) {
    if ((*param_1 & 1) == 0) {
      uVar5 = (longlong)param_1 + 2;
    }
    else {
      uVar5 = param_1[2];
    }
    if (uVar6 - param_2 != 0) {
      uVar4 = 0;
      if (param_3 < (undefined8 *)(uVar5 + uVar6 * 2)) {
        uVar4 = param_4;
      }
      puVar1 = (undefined8 *)(uVar5 + param_2 * 2);
      if (param_3 < puVar1) {
        uVar4 = 0;
      }
      param_3 = (undefined8 *)((longlong)param_3 + uVar4 * 2);
      FUN_14000ff70((undefined8 *)((longlong)puVar1 + param_4 * 2),puVar1,(uVar6 - param_2) * 2);
    }
    FUN_14000ff70((undefined8 *)(uVar5 + param_2 * 2),param_3,param_4 * 2);
    uVar6 = uVar6 + param_4;
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)uVar6 * '\x02';
    }
    else {
      param_1[1] = uVar6;
    }
    *(undefined2 *)(uVar5 + uVar6 * 2) = 0;
  }
  return param_1;
}

