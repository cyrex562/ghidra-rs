
undefined8 entry(undefined8 param_1,uint param_2,undefined8 *param_3,ulonglong param_4)

{
  void *pvVar1;
  undefined8 uVar2;
  void *pvVar3;
  bool bVar4;
  
  if (param_2 == 1) {
    DAT_180037094 = 0;
    DAT_180037068 = 1;
  }
  else {
    if ((param_2 == 0) && (DAT_1800370e4 < 1)) {
      DAT_180037068 = 0xffffffff;
      return 0;
    }
    DAT_180037068 = param_2;
    if (param_2 != 2) goto LAB_180001f8b;
  }
  uVar2 = _CRT_INIT(param_1,(ulonglong)param_2,param_3,param_4);
  if ((int)uVar2 == 0) {
    DAT_180037068 = 0xffffffff;
    return 0;
  }
LAB_180001f8b:
  uVar2 = FUN_1800020b0();
  if (param_2 != 1 || (int)uVar2 != 0) {
    if ((param_2 == 3) || (param_2 == 0)) {
      uVar2 = _CRT_INIT(param_1,(ulonglong)param_2,param_3,param_4);
      DAT_180037068 = 0xffffffff;
      return uVar2;
    }
    DAT_180037068 = 0xffffffff;
    return uVar2;
  }
  uVar2 = 0;
  FUN_1800020b0();
  pvVar1 = StackBase;
  if (DAT_1800370e4 < 1) {
    DAT_180037068 = 0xffffffff;
    return 0;
  }
  DAT_1800370e4 = DAT_1800370e4 + -1;
  pvVar3 = (void *)0x0;
  LOCK();
  bVar4 = DAT_1800370d8 == (void *)0x0;
  if (bVar4) {
    DAT_1800370d8 = pvVar1;
  }
  else {
    pvVar3 = DAT_1800370d8;
  }
  UNLOCK();
  if (StackBase != pvVar3 && !bVar4) {
    do {
      Sleep(1000);
      pvVar3 = (void *)0x0;
      LOCK();
      bVar4 = DAT_1800370d8 == (void *)0x0;
      if (bVar4) {
        DAT_1800370d8 = pvVar1;
      }
      else {
        pvVar3 = DAT_1800370d8;
      }
      UNLOCK();
    } while ((!bVar4) && (pvVar1 != pvVar3));
  }
  if (DAT_1800370e0 != 2) {
                    /* WARNING: Subroutine does not return */
    FUN_1800022c0(0x1f,uVar2,param_3,param_4);
  }
  _execute_onexit_table();
  if (bVar4) {
    LOCK();
    UNLOCK();
    DAT_180037068 = 0xffffffff;
    DAT_1800370d8 = (void *)0x0;
    DAT_1800370e0 = 0;
    return 0;
  }
  DAT_180037068 = 0xffffffff;
  DAT_1800370e0 = 0;
  return 0;
}

