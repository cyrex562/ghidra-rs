
/* WARNING: Type propagation algorithm not settling */

undefined4 _CRT_INIT(undefined4 *param_1,int param_2)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  undefined4 uVar5;
  undefined4 in_cr0;
  undefined4 in_cr13;
  undefined8 uVar6;
  
  iVar4 = DAT_100360b0;
                    /* 0x18d5  1  _CRT_INIT */
  if (param_2 == 1) {
    iVar3 = coprocessor_movefromRt(0xf,0,2,in_cr13,in_cr0);
    iVar3 = *(int *)(iVar3 + 4);
    ExclusiveAccess(0x100360b0);
    if (DAT_100360b0 == 0) {
      DataMemoryBarrier(0x1b);
      while (bVar1 = (bool)hasExclusiveAccess(0x100360b0), !bVar1) {
        ExclusiveAccess(0x100360b0);
      }
      bVar1 = true;
      DAT_100360b0 = iVar3;
    }
    else {
      bVar1 = false;
      ClearExclusiveLocal();
    }
    DataMemoryBarrier(0x1b);
    while ((!bVar1 && (iVar3 != iVar4))) {
      Sleep(1000);
      iVar4 = DAT_100360b0;
      ExclusiveAccess(0x100360b0);
      if (DAT_100360b0 == 0) {
        DataMemoryBarrier(0x1b);
        while (bVar1 = (bool)hasExclusiveAccess(0x100360b0), !bVar1) {
          ExclusiveAccess(0x100360b0);
        }
        bVar1 = true;
        DAT_100360b0 = iVar3;
      }
      else {
        bVar1 = false;
        ClearExclusiveLocal();
      }
      DataMemoryBarrier(0x1b);
    }
    if (DAT_100360b4 == 0) {
      DAT_100360b4 = 1;
      FUN_10001ddc();
      iVar4 = initialize_onexit_table(&DAT_100360c4);
      if ((iVar4 == 0) && (iVar4 = initterm_e(&DAT_10032908,&DAT_1003290c), iVar4 == 0)) {
        initterm(&DAT_100328f8,&DAT_100328fc);
        FUN_10001d62();
        DAT_100360b4 = 2;
        bVar2 = true;
      }
      else {
        bVar2 = false;
      }
      if (bVar1) {
        DataMemoryBarrier(0x1b);
        do {
          ExclusiveAccess(0x100360b0);
          bVar1 = (bool)hasExclusiveAccess(0x100360b0);
        } while (!bVar1);
        DAT_100360b0 = 0;
        DataMemoryBarrier(0x1b);
      }
      if (bVar2) {
        tls_callback_0(param_1,2);
        DAT_100360b8 = DAT_100360b8 + 1;
        return 1;
      }
      return 0;
    }
  }
  else {
    if (param_2 != 0) {
      return 1;
    }
    if (DAT_100360b8 < 1) {
      return 0;
    }
    DAT_100360b8 = DAT_100360b8 + -1;
    iVar3 = coprocessor_movefromRt(0xf,0,2,in_cr13,in_cr0);
    iVar3 = *(int *)(iVar3 + 4);
    ExclusiveAccess(0x100360b0);
    if (DAT_100360b0 == 0) {
      DataMemoryBarrier(0x1b);
      while (bVar1 = (bool)hasExclusiveAccess(0x100360b0), !bVar1) {
        ExclusiveAccess(0x100360b0);
      }
      bVar1 = true;
      DAT_100360b0 = iVar3;
    }
    else {
      bVar1 = false;
      ClearExclusiveLocal();
    }
    DataMemoryBarrier(0x1b);
    while ((!bVar1 && (iVar3 != iVar4))) {
      Sleep(1000);
      iVar4 = DAT_100360b0;
      ExclusiveAccess(0x100360b0);
      if (DAT_100360b0 == 0) {
        DataMemoryBarrier(0x1b);
        while (bVar1 = (bool)hasExclusiveAccess(0x100360b0), !bVar1) {
          ExclusiveAccess(0x100360b0);
        }
        bVar1 = true;
        DAT_100360b0 = iVar3;
      }
      else {
        bVar1 = false;
        ClearExclusiveLocal();
      }
      DataMemoryBarrier(0x1b);
    }
    if (DAT_100360b4 == 2) {
      execute_onexit_table(&DAT_100360c4);
      if (!bVar1) {
        DAT_100360b4 = 0;
        return 1;
      }
      DataMemoryBarrier(0x1b);
      do {
        ExclusiveAccess(0x100360b0);
        bVar1 = (bool)hasExclusiveAccess(0x100360b0);
      } while (!bVar1);
      DataMemoryBarrier(0x1b);
      DAT_100360b0 = 0;
      DAT_100360b4 = 0;
      return 1;
    }
  }
  uVar6 = FUN_10001db8(0x1f);
  iVar4 = (int)((ulonglong)uVar6 >> 0x20);
  if (iVar4 == 1) {
    DAT_10036064 = 1;
    DAT_10036084 = 0;
LAB_10001b1c:
    iVar3 = _CRT_INIT((undefined4 *)uVar6,iVar4);
    if (iVar3 != 0) {
LAB_10001b48:
      iVar3 = FUN_10001c70();
      if (iVar4 == 1 && iVar3 == 0) {
        FUN_10001c70();
        iVar4 = DAT_100360b0;
        if (DAT_100360b8 < 1) {
          iVar3 = 0;
        }
        else {
          DAT_100360b8 = DAT_100360b8 + -1;
          iVar3 = coprocessor_movefromRt(0xf,0,2,in_cr13,in_cr0);
          iVar3 = *(int *)(iVar3 + 4);
          ExclusiveAccess(0x100360b0);
          if (DAT_100360b0 == 0) {
            DataMemoryBarrier(0x1b);
            while (bVar1 = (bool)hasExclusiveAccess(0x100360b0), !bVar1) {
              ExclusiveAccess(0x100360b0);
            }
            bVar1 = true;
            DAT_100360b0 = iVar3;
          }
          else {
            bVar1 = false;
            ClearExclusiveLocal();
          }
          DataMemoryBarrier(0x1b);
          while ((!bVar1 && (iVar3 != iVar4))) {
            Sleep(1000);
            iVar4 = DAT_100360b0;
            ExclusiveAccess(0x100360b0);
            if (DAT_100360b0 == 0) {
              DataMemoryBarrier(0x1b);
              while (bVar1 = (bool)hasExclusiveAccess(0x100360b0), !bVar1) {
                ExclusiveAccess(0x100360b0);
              }
              bVar1 = true;
              DAT_100360b0 = iVar3;
            }
            else {
              bVar1 = false;
              ClearExclusiveLocal();
            }
            DataMemoryBarrier(0x1b);
          }
          if (DAT_100360b4 != 2) {
            uVar5 = FUN_10001db8(0x1f);
                    /* WARNING: Could not recover jumptable at 0x1002bd5e. Too many branches */
                    /* WARNING: Treating indirect jump as call */
            uVar5 = _register_onexit_function(&DAT_100360c4,uVar5);
            return uVar5;
          }
          execute_onexit_table(&DAT_100360c4);
          iVar3 = 0;
          DAT_100360b4 = 0;
          if (bVar1) {
            DataMemoryBarrier(0x1b);
            do {
              ExclusiveAccess(0x100360b0);
              bVar1 = (bool)hasExclusiveAccess(0x100360b0);
            } while (!bVar1);
            DAT_100360b0 = 0;
            DataMemoryBarrier(0x1b);
            iVar3 = 0;
          }
        }
      }
      else if (iVar4 == 3 || iVar4 == 0) {
        iVar3 = _CRT_INIT((undefined4 *)uVar6,iVar4);
      }
      goto LAB_10001c40;
    }
  }
  else if ((iVar4 != 0) || (0 < DAT_100360b8)) {
    DAT_10036064 = iVar4;
    if (iVar4 == 2) goto LAB_10001b1c;
    goto LAB_10001b48;
  }
  iVar3 = 0;
LAB_10001c40:
  DAT_10036064 = 0xffffffff;
                    /* WARNING: Could not recover jumptable at 0x10001c4c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar5 = (*(code *)0x10001aeb)(iVar3);
  return uVar5;
}

