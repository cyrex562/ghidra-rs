
int entry(undefined4 param_1,int param_2)

{
  void *pvVar1;
  int iVar2;
  void *pvVar3;
  bool bVar4;
  
  if (param_2 == 1) {
    DAT_10040084 = 0;
    DAT_10040064 = 1;
  }
  else {
    DAT_10040064 = param_2;
    if ((param_2 == 0) && (DAT_100400b8 < 1)) {
      DAT_10040064 = 0xffffffff;
      return 0;
    }
    if (param_2 != 2) goto LAB_10001f2b;
  }
  iVar2 = _CRT_INIT_12(param_1,param_2);
  if (iVar2 == 0) {
    DAT_10040064 = 0xffffffff;
    return 0;
  }
LAB_10001f2b:
  iVar2 = FUN_10002030();
  if (param_2 != 1 || iVar2 != 0) {
    if ((param_2 == 3) || (param_2 == 0)) {
      iVar2 = _CRT_INIT_12(param_1,param_2);
      DAT_10040064 = 0xffffffff;
      return iVar2;
    }
    DAT_10040064 = 0xffffffff;
    return iVar2;
  }
  FUN_10002030();
  pvVar1 = StackBase;
  if (DAT_100400b8 < 1) {
    DAT_10040064 = 0xffffffff;
    return 0;
  }
  DAT_100400b8 = DAT_100400b8 + -1;
  pvVar3 = (void *)0x0;
  LOCK();
  bVar4 = DAT_100400b0 == (void *)0x0;
  if (bVar4) {
    DAT_100400b0 = pvVar1;
  }
  else {
    pvVar3 = DAT_100400b0;
  }
  UNLOCK();
  if (StackBase != pvVar3 && !bVar4) {
    do {
      Sleep(1000);
      pvVar3 = (void *)0x0;
      LOCK();
      bVar4 = DAT_100400b0 == (void *)0x0;
      if (bVar4) {
        DAT_100400b0 = pvVar1;
      }
      else {
        pvVar3 = DAT_100400b0;
      }
      UNLOCK();
    } while ((!bVar4) && (pvVar1 != pvVar3));
  }
  if (DAT_100400b4 != 2) {
                    /* WARNING: Subroutine does not return */
    FUN_100021d0(0x1f);
  }
  execute_onexit_table(&DAT_100400c4);
  if (bVar4) {
    LOCK();
    UNLOCK();
    DAT_10040064 = 0xffffffff;
    DAT_100400b0 = (void *)0x0;
    DAT_100400b4 = 0;
    return 0;
  }
  DAT_10040064 = 0xffffffff;
  DAT_100400b4 = 0;
  return 0;
}

