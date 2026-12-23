
void sqlite3ExprDeleteNN(long param_1,char *param_2)

{
  int iVar1;
  long lVar2;
  uint uVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  
  if ((*(ushort *)(param_2 + 5) & 0x8040) == 0) {
    if ((*(long *)(param_2 + 0x10) != 0) && (*param_2 != -0x4f)) {
      sqlite3ExprDeleteNN(param_1);
    }
    if (*(long *)(param_2 + 0x18) == 0) {
      uVar3 = *(uint *)(param_2 + 4);
      lVar2 = *(long *)(param_2 + 0x20);
      if ((uVar3 >> 0xb & 1) == 0) {
        if (lVar2 != 0) {
          exprListDeleteNN(param_1);
          uVar3 = *(uint *)(param_2 + 4);
        }
        if ((uVar3 >> 0x18 & 1) != 0) {
          sqlite3WindowDelete(param_1,*(undefined8 *)(param_2 + 0x40));
        }
      }
      else if (lVar2 != 0) {
        clearSelect(param_1,lVar2,1);
      }
    }
    else {
      sqlite3ExprDeleteNN(param_1);
    }
  }
  if (((param_2[6] & 1U) != 0) &&
     (puVar5 = *(undefined8 **)(param_2 + 8), puVar5 != (undefined8 *)0x0)) {
    if (param_1 == 0) {
LAB_0107da70:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar5);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar5);
    }
    else if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) goto LAB_0107da70;
      if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107da70;
        uVar4 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar5;
        *puVar5 = uVar4;
      }
      else {
        uVar4 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar5;
        *puVar5 = uVar4;
      }
    }
    else {
      measureAllocationSize(param_1,puVar5);
    }
  }
  if (((byte)param_2[7] >> 3 & 1) != 0) {
    return;
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(char **)(param_1 + 0x1e8)) {
      if (param_2 < *(char **)(param_1 + 0x1d8)) {
        if (param_2 < *(char **)(param_1 + 0x1e0)) goto LAB_0107db0c;
        uVar4 = *(undefined8 *)(param_1 + 0x1c0);
        *(char **)(param_1 + 0x1c0) = param_2;
      }
      else {
        uVar4 = *(undefined8 *)(param_1 + 0x1d0);
        *(char **)(param_1 + 0x1d0) = param_2;
      }
      *(undefined8 *)param_2 = uVar4;
      return;
    }
  }
LAB_0107db0c:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_2);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0107db60. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_2);
  return;
}

