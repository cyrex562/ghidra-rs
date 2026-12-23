
void sqlite3CollapseDatabaseArray(long param_1)

{
  long lVar1;
  int iVar2;
  int iVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  long lVar7;
  long lVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  
  if (*(int *)(param_1 + 0x28) < 3) {
    *(undefined4 *)(param_1 + 0x28) = 2;
  }
  else {
    lVar8 = 2;
    lVar7 = 0;
    iVar3 = 2;
    do {
      lVar1 = *(long *)(param_1 + 0x20) + lVar7;
      if (*(long *)(lVar1 + 0x48) == 0) {
        puVar4 = *(undefined8 **)(lVar1 + 0x40);
        if (puVar4 == (undefined8 *)0x0) {
LAB_01082b6c:
          *(undefined8 *)(lVar1 + 0x40) = 0;
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar4) {
LAB_01082b2c:
            if (sqlite3Config != 0) {
              iVar2 = (*DAT_01118580)(puVar4);
              sqlite3Stat = sqlite3Stat - iVar2;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar4);
            goto LAB_01082b6c;
          }
          if (puVar4 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar4 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01082b2c;
            uVar6 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar4;
          }
          else {
            uVar6 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar4;
          }
          *(undefined8 *)(lVar1 + 0x40) = 0;
          *puVar4 = uVar6;
        }
        else {
          measureAllocationSize(param_1);
          *(undefined8 *)(lVar1 + 0x40) = 0;
        }
      }
      else {
        if (iVar3 < lVar8) {
          uVar10 = *(undefined8 *)(lVar1 + 0x40);
          uVar9 = *(undefined8 *)(lVar1 + 0x58);
          uVar6 = *(undefined8 *)(lVar1 + 0x50);
          puVar4 = (undefined8 *)(*(long *)(param_1 + 0x20) + (long)iVar3 * 0x20);
          puVar4[1] = *(undefined8 *)(lVar1 + 0x48);
          *puVar4 = uVar10;
          puVar4[3] = uVar9;
          puVar4[2] = uVar6;
        }
        iVar3 = iVar3 + 1;
      }
      lVar8 = lVar8 + 1;
      lVar7 = lVar7 + 0x20;
    } while (lVar8 < *(int *)(param_1 + 0x28));
    *(int *)(param_1 + 0x28) = iVar3;
    if (2 < iVar3) {
      return;
    }
  }
  puVar5 = *(undefined8 **)(param_1 + 0x20);
  puVar4 = (undefined8 *)(param_1 + 0x290);
  if (puVar5 == puVar4) {
    return;
  }
  uVar10 = puVar5[4];
  uVar9 = puVar5[7];
  uVar6 = puVar5[6];
  uVar12 = puVar5[1];
  uVar11 = *puVar5;
  uVar14 = puVar5[3];
  uVar13 = puVar5[2];
  *(undefined8 *)(param_1 + 0x2b8) = puVar5[5];
  *(undefined8 *)(param_1 + 0x2b0) = uVar10;
  *(undefined8 *)(param_1 + 0x2c8) = uVar9;
  *(undefined8 *)(param_1 + 0x2c0) = uVar6;
  *(undefined8 *)(param_1 + 0x298) = uVar12;
  *puVar4 = uVar11;
  *(undefined8 *)(param_1 + 0x2a8) = uVar14;
  *(undefined8 *)(param_1 + 0x2a0) = uVar13;
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1);
    goto LAB_01082c74;
  }
  if (puVar5 < *(undefined8 **)(param_1 + 0x1e8)) {
    if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
      if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01082c04;
      uVar6 = *(undefined8 *)(param_1 + 0x1c0);
      *(undefined8 **)(param_1 + 0x1c0) = puVar5;
    }
    else {
      uVar6 = *(undefined8 *)(param_1 + 0x1d0);
      *(undefined8 **)(param_1 + 0x1d0) = puVar5;
    }
    *puVar5 = uVar6;
  }
  else {
LAB_01082c04:
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(puVar5);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar5);
  }
LAB_01082c74:
  *(undefined8 **)(param_1 + 0x20) = puVar4;
  return;
}

