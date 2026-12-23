
void whereUndoExprMods(undefined8 *param_1)

{
  undefined8 *puVar1;
  int iVar2;
  long lVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  
  puVar5 = (undefined8 *)param_1[0xb];
  do {
    if (puVar5 == (undefined8 *)0x0) {
      return;
    }
    puVar1 = (undefined8 *)puVar5[1];
    param_1[0xb] = *puVar5;
    uVar4 = puVar5[2];
    puVar1[1] = puVar5[3];
    *puVar1 = uVar4;
    uVar10 = puVar5[7];
    uVar9 = puVar5[6];
    uVar6 = puVar5[9];
    uVar4 = puVar5[8];
    uVar8 = puVar5[5];
    uVar7 = puVar5[4];
    puVar1[8] = puVar5[10];
    puVar1[5] = uVar10;
    puVar1[4] = uVar9;
    puVar1[7] = uVar6;
    puVar1[6] = uVar4;
    puVar1[3] = uVar8;
    puVar1[2] = uVar7;
    lVar3 = *(long *)*param_1;
    if (lVar3 == 0) {
LAB_010c8438:
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(puVar5);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar5);
    }
    else if (*(long *)(lVar3 + 0x2f8) == 0) {
      if (*(undefined8 **)(lVar3 + 0x1e8) <= puVar5) goto LAB_010c8438;
      if (puVar5 < *(undefined8 **)(lVar3 + 0x1d8)) {
        if (puVar5 < *(undefined8 **)(lVar3 + 0x1e0)) goto LAB_010c8438;
        uVar4 = *(undefined8 *)(lVar3 + 0x1c0);
        *(undefined8 **)(lVar3 + 0x1c0) = puVar5;
        *puVar5 = uVar4;
      }
      else {
        uVar4 = *(undefined8 *)(lVar3 + 0x1d0);
        *(undefined8 **)(lVar3 + 0x1d0) = puVar5;
        *puVar5 = uVar4;
      }
    }
    else {
      measureAllocationSize(lVar3,puVar5);
    }
    puVar5 = (undefined8 *)param_1[0xb];
  } while( true );
}

