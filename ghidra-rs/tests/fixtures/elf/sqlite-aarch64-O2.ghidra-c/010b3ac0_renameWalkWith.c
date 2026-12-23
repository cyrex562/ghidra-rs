
void renameWalkWith(undefined8 *param_1,long param_2)

{
  int iVar1;
  long lVar2;
  long *plVar3;
  long lVar4;
  long lVar5;
  ulong uVar6;
  long *plVar7;
  int *piVar8;
  undefined8 uVar9;
  uint uVar10;
  uint *puVar11;
  long *local_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  undefined8 uStack_98;
  long *local_90;
  code *pcStack_88;
  undefined8 local_80;
  undefined8 uStack_78;
  undefined8 uStack_70;
  undefined8 uStack_68;
  
  piVar8 = *(int **)(param_2 + 0x68);
  if (piVar8 == (int *)0x0) {
    return;
  }
  plVar7 = (long *)*param_1;
  if ((*(byte *)(*(long *)(piVar8 + 8) + 4) >> 6 & 1) == 0) {
    lVar2 = sqlite3WithDup(*plVar7,piVar8);
    if (lVar2 == 0) goto LAB_010b3b70;
    if (*plVar7 == 0) {
      plVar3 = (long *)sqlite3Malloc(0x18);
    }
    else {
      plVar3 = (long *)sqlite3DbMallocRawNN(*plVar7,0x18);
    }
    if (plVar3 != (long *)0x0) {
      lVar4 = plVar7[0x30];
      lVar5 = plVar7[6];
      plVar7[0x30] = (long)plVar3;
      *plVar3 = lVar4;
      plVar3[1] = lVar2;
      plVar3[2] = (long)sqlite3WithDelete;
      if ((int)lVar5 == 0) {
        lVar5 = plVar7[0x2f];
        plVar7[0x2f] = lVar2;
        *(long *)(lVar2 + 8) = lVar5;
      }
      goto LAB_010b3b70;
    }
    sqlite3WithDelete(*plVar7,lVar2);
  }
  lVar2 = 0;
LAB_010b3b70:
  if (0 < *piVar8) {
    lVar5 = 0;
    do {
      uVar9 = *(undefined8 *)(piVar8 + lVar5 * 0xc + 8);
      uStack_98 = 0;
      local_a0 = 0;
      uStack_a8 = 0;
      local_b0 = 0;
      uStack_b8 = 0;
      local_c0 = 0;
      local_c8 = plVar7;
      if (lVar2 != 0) {
        sqlite3SelectPrep(plVar7,uVar9,&local_c8);
      }
      if (*(char *)(*local_c8 + 99) != '\0') {
        return;
      }
      sqlite3WalkSelect(param_1,uVar9);
      puVar11 = *(uint **)(piVar8 + lVar5 * 0xc + 6);
      if (puVar11 != (uint *)0x0) {
        uStack_78 = 0;
        local_80 = 0;
        uStack_68 = 0;
        uStack_70 = 0;
        uVar10 = *puVar11;
        pcStack_88 = renameUnmapExprCb;
        local_90 = plVar7;
        if (0 < (int)uVar10) {
          lVar4 = 8;
          if (*(long *)(puVar11 + 2) != 0) goto LAB_010b3c54;
          do {
            do {
              if ((int)uVar10 < 2) goto LAB_010b3c68;
              uVar10 = uVar10 - 1;
              lVar4 = lVar4 + 0x18;
            } while (*(long *)((long)puVar11 + lVar4) == 0);
LAB_010b3c54:
            iVar1 = walkExpr(&local_90);
          } while (iVar1 == 0);
LAB_010b3c68:
          uVar10 = *puVar11;
          if (0 < (int)uVar10) {
            uVar6 = 0;
            do {
              if (((*(byte *)((long)puVar11 + uVar6 * 0x18 + 0x19) & 3) == 0) &&
                 (plVar3 = (long *)plVar7[0x31], plVar3 != (long *)0x0)) {
                do {
                  if (*plVar3 == *(long *)(puVar11 + uVar6 * 6 + 4)) {
                    *plVar3 = 0;
                    break;
                  }
                  plVar3 = (long *)plVar3[3];
                } while (plVar3 != (long *)0x0);
              }
              uVar6 = uVar6 + 1;
            } while (uVar6 != uVar10);
          }
        }
      }
      lVar5 = lVar5 + 1;
    } while (lVar5 < *piVar8);
  }
  if ((lVar2 != 0) && (plVar7[0x2f] == lVar2)) {
    plVar7[0x2f] = *(long *)(lVar2 + 8);
  }
  return;
}

