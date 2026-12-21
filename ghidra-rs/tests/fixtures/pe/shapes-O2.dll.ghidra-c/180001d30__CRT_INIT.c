
undefined8 _CRT_INIT(undefined8 param_1,undefined8 param_2,undefined8 *param_3,ulonglong param_4)

{
  void *pvVar1;
  bool bVar2;
  int iVar3;
  void *pvVar4;
  undefined8 uVar5;
  bool bVar6;
  
                    /* 0x1d30  1  _CRT_INIT */
  pvVar1 = StackBase;
  if ((int)param_2 == 1) {
    pvVar4 = (void *)0x0;
    LOCK();
    bVar6 = DAT_1800370d8 == (void *)0x0;
    if (bVar6) {
      DAT_1800370d8 = pvVar1;
    }
    else {
      pvVar4 = DAT_1800370d8;
    }
    UNLOCK();
    uVar5 = param_1;
    if (StackBase != pvVar4 && !bVar6) {
      do {
        uVar5 = 1000;
        Sleep(1000);
        pvVar4 = (void *)0x0;
        LOCK();
        bVar6 = DAT_1800370d8 == (void *)0x0;
        if (bVar6) {
          DAT_1800370d8 = pvVar1;
        }
        else {
          pvVar4 = DAT_1800370d8;
        }
        UNLOCK();
      } while ((!bVar6) && (pvVar1 != pvVar4));
    }
    if (DAT_1800370e0 != 0) goto LAB_180001f0e;
    DAT_1800370e0 = 1;
    FUN_180002300(uVar5,param_2,param_3,param_4);
    iVar3 = _initialize_onexit_table(&DAT_1800370f0);
    if ((iVar3 == 0) && (iVar3 = _initterm_e(&DAT_180033498), iVar3 == 0)) {
      _initterm(&DAT_180033478);
      FUN_180002230();
      DAT_1800370e0 = 2;
      bVar2 = true;
    }
    else {
      bVar2 = false;
    }
    if (bVar6) {
      LOCK();
      DAT_1800370d8 = (void *)0x0;
      UNLOCK();
    }
    if (bVar2) {
      tls_callback_0(param_1,2);
      DAT_1800370e4 = DAT_1800370e4 + 1;
      return 1;
    }
  }
  else {
    if ((int)param_2 != 0) {
      return 1;
    }
    if (0 < DAT_1800370e4) {
      DAT_1800370e4 = DAT_1800370e4 + -1;
      pvVar4 = (void *)0x0;
      LOCK();
      bVar6 = DAT_1800370d8 == (void *)0x0;
      if (bVar6) {
        DAT_1800370d8 = pvVar1;
      }
      else {
        pvVar4 = DAT_1800370d8;
      }
      UNLOCK();
      if (StackBase != pvVar4 && !bVar6) {
        do {
          Sleep(1000);
          pvVar4 = (void *)0x0;
          LOCK();
          bVar6 = DAT_1800370d8 == (void *)0x0;
          if (bVar6) {
            DAT_1800370d8 = pvVar1;
          }
          else {
            pvVar4 = DAT_1800370d8;
          }
          UNLOCK();
        } while ((!bVar6) && (pvVar1 != pvVar4));
      }
      if (DAT_1800370e0 == 2) {
        _execute_onexit_table(&DAT_1800370f0);
        if (bVar6) {
          LOCK();
          UNLOCK();
          DAT_1800370d8 = (void *)0x0;
          DAT_1800370e0 = 0;
          return 1;
        }
        DAT_1800370e0 = 0;
        return 1;
      }
LAB_180001f0e:
                    /* WARNING: Subroutine does not return */
      FUN_1800022c0(0x1f,param_2,param_3,param_4);
    }
  }
  return 0;
}

