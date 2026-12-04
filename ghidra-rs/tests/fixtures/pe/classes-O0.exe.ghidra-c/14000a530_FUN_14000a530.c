
ulonglong *
FUN_14000a530(ulonglong *param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4,byte param_5)

{
  byte bVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  bVar1 = (byte)*param_1;
  if ((bVar1 & 1) == 0) {
    uVar4 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar4 = param_1[1];
  }
  uVar2 = uVar4 - param_2;
  if (uVar4 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140009340((ulonglong)bVar1,param_2,param_3,param_4);
  }
  uVar6 = param_3;
  if (uVar2 < param_3) {
    uVar6 = uVar2;
  }
  lVar3 = 0x16;
  if ((bVar1 & 1) != 0) {
    lVar3 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar6 - uVar4) + lVar3 < param_4) {
    FUN_1400095c0(param_1,lVar3,((uVar4 + param_4) - uVar6) - lVar3,uVar4,param_2,uVar6,param_4);
    uVar5 = param_1[2];
  }
  else {
    if ((*param_1 & 1) == 0) {
      uVar5 = (longlong)param_1 + 1;
    }
    else {
      uVar5 = param_1[2];
    }
    if (param_3 < uVar2 && param_4 != uVar6) {
      FUN_140012980((undefined8 *)(uVar5 + param_2 + param_4),
                    (undefined8 *)(uVar5 + param_2 + uVar6),uVar2 - uVar6);
    }
    if (param_4 == 0) goto LAB_14000a613;
  }
  FUN_140011c90((undefined1 (*) [16])(param_2 + uVar5),(uint)param_5,param_4);
LAB_14000a613:
  uVar4 = (param_4 - uVar6) + uVar4;
  if ((*param_1 & 1) == 0) {
    *(char *)param_1 = (char)uVar4 * '\x02';
  }
  else {
    param_1[1] = uVar4;
  }
  *(undefined1 *)(uVar5 + uVar4) = 0;
  return param_1;
}

