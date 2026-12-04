
ulonglong * FUN_140006eb0(ulonglong *param_1,undefined8 *param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar1 = FUN_14000f200((longlong)param_2);
  uVar3 = *param_1;
  lVar2 = 0x16;
  if ((*param_1 & 1) != 0) {
    lVar2 = (uVar3 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar3 & 1) == 0) {
    uVar4 = (ulonglong)((uint)(uVar3 >> 1) & 0x7f);
  }
  else {
    uVar4 = param_1[1];
  }
  if (lVar2 - uVar4 < uVar1) {
    FUN_140007060(param_1,lVar2,(uVar1 - lVar2) + uVar4,uVar4,uVar4,0,uVar1,param_2);
  }
  else if (uVar1 != 0) {
    if ((uVar3 & 1) == 0) {
      uVar3 = (longlong)param_1 + 1;
    }
    else {
      uVar3 = param_1[2];
    }
    FUN_14000ff70((undefined8 *)(uVar3 + uVar4),param_2,uVar1);
    uVar1 = uVar1 + uVar4;
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)uVar1 * '\x02';
    }
    else {
      param_1[1] = uVar1;
    }
    *(undefined1 *)(uVar3 + uVar1) = 0;
  }
  return param_1;
}

