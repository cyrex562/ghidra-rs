
ulonglong * FUN_1400097a0(ulonglong *param_1,byte *param_2,ulonglong param_3,ulonglong param_4)

{
  byte bVar1;
  ulonglong uVar2;
  longlong lVar3;
  byte *pbVar4;
  ulonglong uVar5;
  
  bVar1 = *param_2;
  if ((bVar1 & 1) == 0) {
    uVar2 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar2 = *(ulonglong *)(param_2 + 8);
  }
  if (uVar2 < param_3) {
                    /* WARNING: Subroutine does not return */
    FUN_140008f90((ulonglong)bVar1,param_2,param_3,param_4);
  }
  if ((bVar1 & 1) == 0) {
    pbVar4 = param_2 + 2;
  }
  else {
    pbVar4 = *(byte **)(param_2 + 0x10);
  }
  if (uVar2 - param_3 < param_4) {
    param_4 = uVar2 - param_3;
  }
  uVar2 = *param_1;
  lVar3 = 10;
  if ((*param_1 & 1) != 0) {
    lVar3 = (uVar2 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar2 & 1) == 0) {
    uVar5 = (ulonglong)((uint)(uVar2 >> 1) & 0x7f);
  }
  else {
    uVar5 = param_1[1];
  }
  if (lVar3 - uVar5 < param_4) {
    FUN_140009630(param_1,lVar3,(param_4 - lVar3) + uVar5,uVar5,uVar5,0,param_4,
                  (undefined8 *)(pbVar4 + param_3 * 2));
  }
  else if (param_4 != 0) {
    if ((uVar2 & 1) == 0) {
      uVar2 = (longlong)param_1 + 2;
    }
    else {
      uVar2 = param_1[2];
    }
    FUN_14000ff70((undefined8 *)(uVar2 + uVar5 * 2),(undefined8 *)(pbVar4 + param_3 * 2),param_4 * 2
                 );
    uVar5 = uVar5 + param_4;
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)uVar5 * '\x02';
    }
    else {
      param_1[1] = uVar5;
    }
    *(undefined2 *)(uVar2 + uVar5 * 2) = 0;
  }
  return param_1;
}

