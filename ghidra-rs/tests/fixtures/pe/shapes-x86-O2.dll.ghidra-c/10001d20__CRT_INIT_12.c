
undefined4 _CRT_INIT_12(undefined4 param_1,int param_2)

{
  void *pvVar1;
  bool bVar2;
  bool bVar3;
  void *pvVar4;
  int iVar5;
  bool bVar6;
  
                    /* 0x1d20  1  _CRT_INIT@12 */
  pvVar1 = StackBase;
  if (param_2 == 1) {
    pvVar4 = (void *)0x0;
    LOCK();
    bVar6 = DAT_100400b0 == (void *)0x0;
    if (bVar6) {
      DAT_100400b0 = pvVar1;
    }
    else {
      pvVar4 = DAT_100400b0;
    }
    UNLOCK();
    if (StackBase != pvVar4 && !bVar6) {
      do {
        Sleep(1000);
        pvVar4 = (void *)0x0;
        LOCK();
        bVar6 = DAT_100400b0 == (void *)0x0;
        if (bVar6) {
          DAT_100400b0 = pvVar1;
        }
        else {
          pvVar4 = DAT_100400b0;
        }
        UNLOCK();
      } while ((!bVar6) && (pvVar1 != pvVar4));
    }
    if (DAT_100400b4 != 0) goto LAB_10001ec9;
    DAT_100400b4 = 1;
    FUN_10002200();
    iVar5 = initialize_onexit_table(&DAT_100400c4);
    if ((iVar5 == 0) && (iVar5 = initterm_e(&DAT_1003e568,&DAT_1003e56c), iVar5 == 0)) {
      initterm(&DAT_1003e558,&DAT_1003e55c);
      FUN_10002170();
      DAT_100400b4 = 2;
      bVar3 = true;
      bVar2 = true;
    }
    else {
      bVar3 = false;
      bVar2 = false;
    }
    if (bVar6) {
      LOCK();
      DAT_100400b0 = (void *)0x0;
      UNLOCK();
      bVar2 = bVar3;
    }
    if (bVar2) {
      tls_callback_0(param_1,2);
      DAT_100400b8 = DAT_100400b8 + 1;
      return 1;
    }
  }
  else {
    if (param_2 != 0) {
      return 1;
    }
    if (0 < DAT_100400b8) {
      DAT_100400b8 = DAT_100400b8 + -1;
      pvVar4 = (void *)0x0;
      LOCK();
      bVar6 = DAT_100400b0 == (void *)0x0;
      if (bVar6) {
        DAT_100400b0 = pvVar1;
      }
      else {
        pvVar4 = DAT_100400b0;
      }
      UNLOCK();
      if (StackBase != pvVar4 && !bVar6) {
        do {
          Sleep(1000);
          pvVar4 = (void *)0x0;
          LOCK();
          bVar6 = DAT_100400b0 == (void *)0x0;
          if (bVar6) {
            DAT_100400b0 = pvVar1;
          }
          else {
            pvVar4 = DAT_100400b0;
          }
          UNLOCK();
        } while ((!bVar6) && (pvVar1 != pvVar4));
      }
      if (DAT_100400b4 == 2) {
        execute_onexit_table(&DAT_100400c4);
        if (bVar6) {
          LOCK();
          DAT_100400b0 = (void *)0x0;
          UNLOCK();
        }
        DAT_100400b4 = 0;
        return 1;
      }
LAB_10001ec9:
                    /* WARNING: Subroutine does not return */
      FUN_100021d0(0x1f);
    }
  }
  return 0;
}

