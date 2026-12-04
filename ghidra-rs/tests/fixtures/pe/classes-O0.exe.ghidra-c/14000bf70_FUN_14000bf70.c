
ulonglong * FUN_14000bf70(ulonglong *param_1,undefined8 *param_2,ulonglong param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar2 = *param_1;
  lVar1 = 10;
  if ((*param_1 & 1) != 0) {
    lVar1 = (uVar2 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar2 & 1) == 0) {
    uVar3 = (ulonglong)((uint)(uVar2 >> 1) & 0x7f);
  }
  else {
    uVar3 = param_1[1];
  }
  if (lVar1 - uVar3 < param_3) {
    FUN_14000c040(param_1,lVar1,(param_3 - lVar1) + uVar3,uVar3,uVar3,0,param_3,param_2);
  }
  else if (param_3 != 0) {
    if ((uVar2 & 1) == 0) {
      uVar2 = (longlong)param_1 + 2;
    }
    else {
      uVar2 = param_1[2];
    }
    FUN_140012980((undefined8 *)(uVar2 + uVar3 * 2),param_2,param_3 * 2);
    uVar3 = uVar3 + param_3;
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)uVar3 * '\x02';
    }
    else {
      param_1[1] = uVar3;
    }
    *(undefined2 *)(uVar2 + uVar3 * 2) = 0;
  }
  return param_1;
}

