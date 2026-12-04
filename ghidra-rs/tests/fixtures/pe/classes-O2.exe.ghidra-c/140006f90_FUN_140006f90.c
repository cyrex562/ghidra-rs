
ulonglong * FUN_140006f90(ulonglong *param_1,undefined8 *param_2,ulonglong param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar3 = *param_1;
  lVar1 = 0x16;
  if ((*param_1 & 1) != 0) {
    lVar1 = (uVar3 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar3 & 1) == 0) {
    uVar2 = (ulonglong)((uint)(uVar3 >> 1) & 0x7f);
  }
  else {
    uVar2 = param_1[1];
  }
  if (lVar1 - uVar2 < param_3) {
    FUN_140007060(param_1,lVar1,(param_3 - lVar1) + uVar2,uVar2,uVar2,0,param_3,param_2);
  }
  else if (param_3 != 0) {
    if ((uVar3 & 1) == 0) {
      uVar3 = (longlong)param_1 + 1;
    }
    else {
      uVar3 = param_1[2];
    }
    FUN_14000ff70((undefined8 *)(uVar3 + uVar2),param_2,param_3);
    uVar2 = uVar2 + param_3;
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)uVar2 * '\x02';
    }
    else {
      param_1[1] = uVar2;
    }
    *(undefined1 *)(uVar3 + uVar2) = 0;
  }
  return param_1;
}

