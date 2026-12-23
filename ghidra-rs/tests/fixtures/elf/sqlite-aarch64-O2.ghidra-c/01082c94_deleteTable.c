
void deleteTable(long param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  int iVar2;
  int iVar3;
  long *plVar4;
  undefined8 uVar5;
  long *plVar6;
  long lVar7;
  undefined8 *puVar8;
  long lVar9;
  undefined8 *puVar10;
  
  puVar8 = (undefined8 *)param_2[2];
  while (puVar8 != (undefined8 *)0x0) {
    puVar10 = (undefined8 *)puVar8[5];
    if (((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) &&
       (*(char *)((long)param_2 + 0x3f) != '\x01')) {
      sqlite3HashInsert(puVar8[6] + 0x20,*puVar8,0);
    }
    sqlite3FreeIndex(param_1,puVar8);
    puVar8 = puVar10;
  }
  if (*(char *)((long)param_2 + 0x3f) == '\x01') {
    if ((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) {
      plVar4 = (long *)param_2[10];
      param_2[10] = 0;
      while (plVar4 != (long *)0x0) {
        lVar9 = *plVar4;
        plVar6 = (long *)plVar4[5];
        if (lVar9 == 0) {
          lVar7 = 0;
          param_2[10] = plVar4;
        }
        else {
          lVar7 = *(long *)(lVar9 + 0x240);
          *(long **)(lVar9 + 0x240) = plVar4;
        }
        plVar4[5] = lVar7;
        plVar4 = plVar6;
      }
    }
    puVar8 = (undefined8 *)param_2[9];
    if (puVar8 != (undefined8 *)0x0) {
      if (0 < *(int *)(param_2 + 8)) {
        lVar9 = 0;
        do {
          if ((lVar9 != 1) &&
             (puVar8 = *(undefined8 **)(param_2[9] + lVar9 * 8), puVar8 != (undefined8 *)0x0)) {
            if (param_1 == 0) {
LAB_01082f14:
              if (sqlite3Config != 0) {
                iVar2 = (*DAT_01118580)(puVar8);
                sqlite3Stat = sqlite3Stat - iVar2;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(puVar8);
            }
            else if (*(long *)(param_1 + 0x2f8) == 0) {
              if (*(undefined8 **)(param_1 + 0x1e8) <= puVar8) goto LAB_01082f14;
              if (puVar8 < *(undefined8 **)(param_1 + 0x1d8)) {
                if (puVar8 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01082f14;
                uVar5 = *(undefined8 *)(param_1 + 0x1c0);
                *(undefined8 **)(param_1 + 0x1c0) = puVar8;
                *puVar8 = uVar5;
              }
              else {
                uVar5 = *(undefined8 *)(param_1 + 0x1d0);
                *(undefined8 **)(param_1 + 0x1d0) = puVar8;
                *puVar8 = uVar5;
              }
            }
            else {
              measureAllocationSize(param_1,puVar8);
            }
          }
          lVar9 = lVar9 + 1;
        } while (lVar9 < *(int *)(param_2 + 8));
        puVar8 = (undefined8 *)param_2[9];
        if (puVar8 == (undefined8 *)0x0) goto LAB_0108301c;
      }
      if (param_1 == 0) {
LAB_01082fd0:
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(puVar8);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar8);
      }
      else if (*(long *)(param_1 + 0x2f8) == 0) {
        if (*(undefined8 **)(param_1 + 0x1e8) <= puVar8) goto LAB_01082fd0;
        if (puVar8 < *(undefined8 **)(param_1 + 0x1d8)) {
          if (puVar8 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01082fd0;
          uVar5 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar8;
          *puVar8 = uVar5;
        }
        else {
          uVar5 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar8;
          *puVar8 = uVar5;
        }
      }
      else {
        measureAllocationSize(param_1,puVar8);
      }
    }
  }
  else if (*(char *)((long)param_2 + 0x3f) == '\0') {
    puVar8 = (undefined8 *)param_2[9];
    while (puVar8 != (undefined8 *)0x0) {
      if ((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) {
        puVar10 = (undefined8 *)puVar8[3];
        if (puVar8[4] == 0) {
          puVar1 = puVar8;
          if (puVar10 != (undefined8 *)0x0) {
            puVar1 = puVar10;
          }
          sqlite3HashInsert(param_2[0xc] + 0x50,puVar1[2]);
          puVar10 = (undefined8 *)puVar8[3];
        }
        else {
          *(undefined8 **)(puVar8[4] + 0x18) = puVar10;
        }
        if (puVar10 != (undefined8 *)0x0) {
          puVar10[4] = puVar8[4];
        }
      }
      fkTriggerDelete(param_1,puVar8[6]);
      fkTriggerDelete(param_1,puVar8[7]);
      puVar10 = (undefined8 *)puVar8[1];
      if (param_1 == 0) {
LAB_01082dc4:
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(puVar8);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar8);
        puVar8 = puVar10;
      }
      else if (*(long *)(param_1 + 0x2f8) == 0) {
        if (*(undefined8 **)(param_1 + 0x1e8) <= puVar8) goto LAB_01082dc4;
        if (puVar8 < *(undefined8 **)(param_1 + 0x1d8)) {
          if (puVar8 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01082dc4;
          uVar5 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar8;
        }
        else {
          uVar5 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar8;
        }
        *puVar8 = uVar5;
        puVar8 = puVar10;
      }
      else {
        measureAllocationSize(param_1,puVar8);
        puVar8 = puVar10;
      }
    }
  }
  else if (param_2[8] != 0) {
    clearSelect(param_1,param_2[8],1);
  }
LAB_0108301c:
  puVar8 = (undefined8 *)param_2[1];
  if (puVar8 != (undefined8 *)0x0) {
    if (*(short *)((long)param_2 + 0x36) < 1) {
LAB_01083108:
      if (param_1 == 0) {
LAB_01083148:
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(puVar8);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar8);
      }
      else if (*(long *)(param_1 + 0x2f8) == 0) {
        if (*(undefined8 **)(param_1 + 0x1e8) <= puVar8) goto LAB_01083148;
        if (puVar8 < *(undefined8 **)(param_1 + 0x1d8)) {
          if (puVar8 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01083148;
          uVar5 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar8;
          *puVar8 = uVar5;
        }
        else {
          uVar5 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar8;
          *puVar8 = uVar5;
        }
      }
      else {
        measureAllocationSize(param_1,puVar8);
      }
    }
    else {
      iVar2 = 0;
      do {
        puVar10 = (undefined8 *)*puVar8;
        if (puVar10 != (undefined8 *)0x0) {
          if (param_1 == 0) {
LAB_010830a4:
            if (sqlite3Config != 0) {
              iVar3 = (*DAT_01118580)(puVar10);
              sqlite3Stat = sqlite3Stat - iVar3;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar10);
          }
          else if (*(long *)(param_1 + 0x2f8) == 0) {
            if (*(undefined8 **)(param_1 + 0x1e8) <= puVar10) goto LAB_010830a4;
            if (puVar10 < *(undefined8 **)(param_1 + 0x1d8)) {
              if (puVar10 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010830a4;
              uVar5 = *(undefined8 *)(param_1 + 0x1c0);
              *(undefined8 **)(param_1 + 0x1c0) = puVar10;
              *puVar10 = uVar5;
            }
            else {
              uVar5 = *(undefined8 *)(param_1 + 0x1d0);
              *(undefined8 **)(param_1 + 0x1d0) = puVar10;
              *puVar10 = uVar5;
            }
          }
          else {
            measureAllocationSize(param_1,puVar10);
          }
        }
        iVar2 = iVar2 + 1;
        puVar8 = puVar8 + 2;
      } while (iVar2 < *(short *)((long)param_2 + 0x36));
      puVar8 = (undefined8 *)param_2[1];
      if (puVar8 != (undefined8 *)0x0) goto LAB_01083108;
    }
    if ((*(char *)((long)param_2 + 0x3f) == '\0') && (param_2[10] != 0)) {
      exprListDeleteNN(param_1);
    }
    if ((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) {
      param_2[1] = 0;
      *(undefined2 *)((long)param_2 + 0x36) = 0;
      if (*(char *)((long)param_2 + 0x3f) == '\0') {
        param_2[10] = 0;
      }
    }
  }
  puVar8 = (undefined8 *)*param_2;
  if (puVar8 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_01083214:
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(puVar8);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar8);
    }
    else if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar8) goto LAB_01083214;
      if (puVar8 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar8 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01083214;
        uVar5 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar8;
        *puVar8 = uVar5;
      }
      else {
        uVar5 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar8;
        *puVar8 = uVar5;
      }
    }
    else {
      measureAllocationSize(param_1,puVar8);
    }
  }
  puVar8 = (undefined8 *)param_2[3];
  if (puVar8 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_010832a8:
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(puVar8);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar8);
    }
    else if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar8) goto LAB_010832a8;
      if (puVar8 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar8 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010832a8;
        uVar5 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar8;
        *puVar8 = uVar5;
      }
      else {
        uVar5 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar8;
        *puVar8 = uVar5;
      }
    }
    else {
      measureAllocationSize(param_1,puVar8);
    }
  }
  if (param_2[4] != 0) {
    exprListDeleteNN(param_1);
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01083358;
        uVar5 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = param_2;
      }
      else {
        uVar5 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = param_2;
      }
      *param_2 = uVar5;
      return;
    }
  }
LAB_01083358:
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(param_2);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x010833b8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_2);
  return;
}

