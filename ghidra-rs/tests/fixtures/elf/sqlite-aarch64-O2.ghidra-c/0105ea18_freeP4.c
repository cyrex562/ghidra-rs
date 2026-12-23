
void freeP4(long param_1,int param_2,undefined8 *param_3)

{
  int iVar1;
  undefined8 uVar2;
  
  if (param_2 < -0xc) {
    if ((2 < param_2 + 0xfU) && (param_2 != -0x11)) {
      if (param_2 == -0x10) {
        freeP4FuncCtx(param_1,param_3);
        return;
      }
      return;
    }
LAB_0105ea78:
    if (param_3 == (undefined8 *)0x0) {
      return;
    }
  }
  else {
    if (param_2 < -9) {
      if (param_2 == -0xc) {
        if (*(long *)(param_1 + 0x2f8) == 0) {
          sqlite3VtabUnlock(param_3);
          return;
        }
        return;
      }
      if (param_2 != -0xb) {
        return;
      }
      if (*(long *)(param_1 + 0x2f8) == 0) {
        sqlite3ValueFree(param_3);
        return;
      }
      freeP4Mem(param_1,param_3);
      return;
    }
    if (param_2 == -9) {
      if (*(long *)(param_1 + 0x2f8) == 0) {
        sqlite3KeyInfoUnref(param_3);
        return;
      }
      return;
    }
    if (param_2 != -8) {
      if (param_2 != -7) {
        return;
      }
      goto LAB_0105ea78;
    }
    if ((*(byte *)((long)param_3 + 4) >> 4 & 1) == 0) {
      return;
    }
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_3);
      return;
    }
    if (param_3 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (param_3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (param_3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0105eb20;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = param_3;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = param_3;
      }
      *param_3 = uVar2;
      return;
    }
  }
LAB_0105eb20:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_3);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0105eb78. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_3);
  return;
}

