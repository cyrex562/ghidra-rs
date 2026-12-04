
ulonglong * FUN_140009480(ulonglong *param_1,wchar_t *param_2)

{
  size_t sVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  sVar1 = wcslen(param_2);
  uVar4 = *param_1;
  lVar2 = 10;
  if ((*param_1 & 1) != 0) {
    lVar2 = (uVar4 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar4 & 1) == 0) {
    uVar3 = (ulonglong)((uint)(uVar4 >> 1) & 0x7f);
  }
  else {
    uVar3 = param_1[1];
  }
  if (lVar2 - uVar3 < sVar1) {
    FUN_140009630(param_1,lVar2,(sVar1 - lVar2) + uVar3,uVar3,uVar3,0,sVar1,(undefined8 *)param_2);
  }
  else if (sVar1 != 0) {
    if ((uVar4 & 1) == 0) {
      uVar4 = (longlong)param_1 + 2;
    }
    else {
      uVar4 = param_1[2];
    }
    FUN_14000ff70((undefined8 *)(uVar4 + uVar3 * 2),(undefined8 *)param_2,sVar1 * 2);
    uVar3 = uVar3 + sVar1;
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)uVar3 * '\x02';
    }
    else {
      param_1[1] = uVar3;
    }
    *(undefined2 *)(uVar4 + uVar3 * 2) = 0;
  }
  return param_1;
}

