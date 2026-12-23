
void sqlite3WhereClauseClear(undefined8 *param_1)

{
  int iVar1;
  uint uVar2;
  undefined8 uVar3;
  long lVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  uint uVar7;
  
  puVar5 = (undefined8 *)param_1[4];
  lVar4 = **(long **)*param_1;
  if (0 < *(int *)((long)param_1 + 0x14)) {
    uVar7 = *(int *)((long)param_1 + 0x14) + 1;
    puVar5 = puVar5 + 4;
    do {
      uVar2 = (uint)*(ushort *)((long)puVar5 + -0xe);
      if (((*(ushort *)((long)puVar5 + -0xe) & 1) != 0) && (puVar5[-4] != 0)) {
        sqlite3ExprDeleteNN(lVar4);
        uVar2 = (uint)*(ushort *)((long)puVar5 + -0xe);
      }
      if (((uVar2 >> 4 & 1) != 0) || ((uVar2 >> 5 & 1) != 0)) {
        puVar6 = (undefined8 *)*puVar5;
        sqlite3WhereClauseClear(puVar6);
        if (puVar6 != (undefined8 *)0x0) {
          if (lVar4 == 0) {
LAB_010d1a5c:
            if (sqlite3Config != 0) {
              iVar1 = (*DAT_01118580)(puVar6);
              sqlite3Stat = sqlite3Stat - iVar1;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar6);
          }
          else if (*(long *)(lVar4 + 0x2f8) == 0) {
            if (*(undefined8 **)(lVar4 + 0x1e8) <= puVar6) goto LAB_010d1a5c;
            if (puVar6 < *(undefined8 **)(lVar4 + 0x1d8)) {
              if (puVar6 < *(undefined8 **)(lVar4 + 0x1e0)) goto LAB_010d1a5c;
              uVar3 = *(undefined8 *)(lVar4 + 0x1c0);
              *(undefined8 **)(lVar4 + 0x1c0) = puVar6;
              *puVar6 = uVar3;
            }
            else {
              uVar3 = *(undefined8 *)(lVar4 + 0x1d0);
              *(undefined8 **)(lVar4 + 0x1d0) = puVar6;
              *puVar6 = uVar3;
            }
          }
          else {
            measureAllocationSize(lVar4,puVar6);
          }
        }
      }
      uVar7 = uVar7 - 1;
      puVar5 = puVar5 + 7;
    } while (1 < uVar7);
    puVar5 = (undefined8 *)param_1[4];
  }
  if ((puVar5 == param_1 + 5) || (puVar5 == (undefined8 *)0x0)) {
    return;
  }
  if (lVar4 != 0) {
    if (*(long *)(lVar4 + 0x2f8) != 0) {
      measureAllocationSize(lVar4,puVar5);
      return;
    }
    if (puVar5 < *(undefined8 **)(lVar4 + 0x1e8)) {
      if (puVar5 < *(undefined8 **)(lVar4 + 0x1d8)) {
        if (puVar5 < *(undefined8 **)(lVar4 + 0x1e0)) goto LAB_010d1b20;
        uVar3 = *(undefined8 *)(lVar4 + 0x1c0);
        *(undefined8 **)(lVar4 + 0x1c0) = puVar5;
      }
      else {
        uVar3 = *(undefined8 *)(lVar4 + 0x1d0);
        *(undefined8 **)(lVar4 + 0x1d0) = puVar5;
      }
      *puVar5 = uVar3;
      return;
    }
  }
LAB_010d1b20:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar5);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x010d1b80. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(puVar5);
  return;
}

