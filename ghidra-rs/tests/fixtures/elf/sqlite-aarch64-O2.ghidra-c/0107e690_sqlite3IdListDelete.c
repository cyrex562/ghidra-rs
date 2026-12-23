
void sqlite3IdListDelete(long param_1,long *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  long lVar4;
  long lVar5;
  
  if (param_2 == (long *)0x0) {
    return;
  }
  if (0 < (int)param_2[1]) {
    lVar4 = 0;
    lVar5 = 0;
    do {
      puVar3 = *(undefined8 **)(*param_2 + lVar4);
      if (puVar3 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_0107e740:
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(puVar3);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar3);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_0107e740;
          if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107e740;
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
      lVar5 = lVar5 + 1;
      lVar4 = lVar4 + 0x10;
    } while (lVar5 < (int)param_2[1]);
  }
  puVar3 = (undefined8 *)*param_2;
  if (puVar3 == (undefined8 *)0x0) {
LAB_0107e830:
    if (param_1 == 0) goto LAB_0107e884;
  }
  else {
    if (param_1 == 0) {
LAB_0107e7e4:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
      goto LAB_0107e830;
    }
    if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_0107e7e4;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107e7e4;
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
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1,param_2);
    return;
  }
  if (*(long **)(param_1 + 0x1e8) <= param_2) {
LAB_0107e884:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(param_2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x0107e8e4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_01118570)(param_2);
    return;
  }
  if (param_2 < *(long **)(param_1 + 0x1d8)) {
    if (param_2 < *(long **)(param_1 + 0x1e0)) goto LAB_0107e884;
    lVar5 = *(long *)(param_1 + 0x1c0);
    *(long **)(param_1 + 0x1c0) = param_2;
  }
  else {
    lVar5 = *(long *)(param_1 + 0x1d0);
    *(long **)(param_1 + 0x1d0) = param_2;
  }
  *param_2 = lVar5;
  return;
}

