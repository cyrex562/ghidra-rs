
ulonglong * FUN_140009bc0(ulonglong *param_1,byte *param_2,ulonglong param_3,ulonglong param_4)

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
    FUN_140009340((ulonglong)bVar1,param_2,param_3,param_4);
  }
  if ((bVar1 & 1) == 0) {
    pbVar4 = param_2 + 1;
  }
  else {
    pbVar4 = *(byte **)(param_2 + 0x10);
  }
  if (uVar2 - param_3 < param_4) {
    param_4 = uVar2 - param_3;
  }
  uVar2 = *param_1;
  lVar3 = 0x16;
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
    FUN_140009a70(param_1,lVar3,(param_4 - lVar3) + uVar5,uVar5,uVar5,0,param_4,
                  (undefined8 *)(pbVar4 + param_3));
  }
  else if (param_4 != 0) {
    if ((uVar2 & 1) == 0) {
      uVar2 = (longlong)param_1 + 1;
    }
    else {
      uVar2 = param_1[2];
    }
    FUN_140012980((undefined8 *)(uVar2 + uVar5),(undefined8 *)(pbVar4 + param_3),param_4);
    uVar5 = uVar5 + param_4;
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)uVar5 * '\x02';
    }
    else {
      param_1[1] = uVar5;
    }
    *(undefined1 *)(uVar2 + uVar5) = 0;
  }
  return param_1;
}

