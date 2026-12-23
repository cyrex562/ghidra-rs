
void whereInfoFree(long param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  ulong uVar4;
  long *plVar5;
  
  if (*(char *)(param_2 + 8) != '\0') {
    uVar4 = 0;
    plVar5 = param_2 + 0x75;
    do {
      if (((*plVar5 != 0) && ((*(byte *)(*plVar5 + 0x29) >> 3 & 1) != 0)) &&
         (puVar3 = (undefined8 *)plVar5[-1], puVar3 != (undefined8 *)0x0)) {
        if (param_1 == 0) {
LAB_010c855c:
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(puVar3);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar3);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_010c855c;
          if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010c855c;
            uVar2 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar3;
            *puVar3 = uVar2;
          }
          else {
            uVar2 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar3;
            *puVar3 = uVar2;
          }
        }
        else {
          measureAllocationSize(param_1,puVar3);
        }
      }
      uVar4 = uVar4 + 1;
      plVar5 = plVar5 + 0xc;
    } while (uVar4 < *(byte *)(param_2 + 8));
  }
  sqlite3WhereClauseClear(param_2 + 0xd);
LAB_010c85d0:
  puVar3 = (undefined8 *)param_2[10];
  if (puVar3 == (undefined8 *)0x0) goto LAB_010c8678;
  param_2[10] = puVar3[8];
  whereLoopClear(param_1,puVar3);
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar3);
      goto LAB_010c85d0;
    }
    if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010c861c;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar3;
        *puVar3 = uVar2;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar3;
        *puVar3 = uVar2;
      }
      goto LAB_010c85d0;
    }
  }
LAB_010c861c:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar3);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar3);
  goto LAB_010c85d0;
LAB_010c8678:
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010c86cc;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = param_2;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = param_2;
      }
      *param_2 = uVar2;
      return;
    }
  }
LAB_010c86cc:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_2);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x010c8718. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_2);
  return;
}

