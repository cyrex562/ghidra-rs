
ulonglong FUN_1400049b0(ulonglong *param_1,ulonglong *param_2)

{
  longlong *plVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar5 = *param_2;
  uVar3 = param_2[1];
  plVar1 = (longlong *)(&DAT_140038240 + (ulonglong)((uint)param_1 & 0x1f0) * 8);
  do {
    LOCK();
    lVar2 = *plVar1;
    *plVar1 = 1;
    UNLOCK();
  } while (lVar2 != 0);
  uVar4 = param_1[1];
  if (uVar3 < uVar4 || uVar3 - uVar4 < (ulonglong)(uVar5 < *param_1)) {
    uVar5 = *param_1;
    uVar3 = uVar4;
  }
  uVar4 = *param_1;
  *param_1 = uVar5;
  param_1[1] = uVar3;
  *plVar1 = 0;
  return uVar4;
}

