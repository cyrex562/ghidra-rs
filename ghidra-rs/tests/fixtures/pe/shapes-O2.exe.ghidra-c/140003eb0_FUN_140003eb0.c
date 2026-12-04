
undefined8 FUN_140003eb0(undefined8 *param_1,undefined8 *param_2)

{
  longlong *plVar1;
  longlong lVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  
  uVar3 = *param_2;
  uVar4 = param_2[1];
  plVar1 = (longlong *)(&DAT_140037140 + (ulonglong)((uint)param_1 & 0x1f0) * 8);
  do {
    LOCK();
    lVar2 = *plVar1;
    *plVar1 = 1;
    UNLOCK();
  } while (lVar2 != 0);
  uVar5 = *param_1;
  param_1[1] = uVar4;
  *param_1 = uVar3;
  *plVar1 = 0;
  return uVar5;
}

