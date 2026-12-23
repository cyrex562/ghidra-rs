
undefined8 FUN_1400d3220(undefined8 *param_1)

{
  longlong *plVar1;
  longlong lVar2;
  undefined8 uVar3;
  
  plVar1 = (longlong *)(&DAT_14011ed00 + (ulonglong)((uint)param_1 & 0x1f0) * 8);
  do {
    LOCK();
    lVar2 = *plVar1;
    *plVar1 = 1;
    UNLOCK();
  } while (lVar2 != 0);
  uVar3 = *param_1;
  *plVar1 = 0;
  return uVar3;
}

