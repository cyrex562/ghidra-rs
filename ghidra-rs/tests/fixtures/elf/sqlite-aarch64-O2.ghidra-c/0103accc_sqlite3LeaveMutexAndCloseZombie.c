
void sqlite3LeaveMutexAndCloseZombie(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  ulong uVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long *plVar8;
  undefined8 *puVar9;
  
  if ((*(char *)(param_1 + 0x6d) != -0x59) || (*(long *)(param_1 + 8) != 0)) {
    return;
  }
  uVar4 = (ulong)*(uint *)(param_1 + 0x28);
  if (0 < (int)*(uint *)(param_1 + 0x28)) {
    plVar8 = (long *)(*(long *)(param_1 + 0x20) + 8);
    do {
      if ((*plVar8 != 0) && (*(int *)(*plVar8 + 0x18) != 0)) {
        return;
      }
      uVar4 = uVar4 - 1;
      plVar8 = plVar8 + 4;
    } while (uVar4 != 0);
  }
  sqlite3RollbackAll(param_1,0);
  sqlite3CloseSavepoints(param_1);
  if (0 < *(int *)(param_1 + 0x28)) {
    lVar6 = *(long *)(param_1 + 0x20);
    if (*(long *)(lVar6 + 8) != 0) {
      sqlite3BtreeClose();
      *(undefined8 *)(lVar6 + 8) = 0;
      *(undefined8 *)(lVar6 + 0x18) = 0;
    }
    if (1 < *(int *)(param_1 + 0x28)) {
      lVar6 = *(long *)(param_1 + 0x20);
      if (*(long *)(lVar6 + 0x28) != 0) {
        sqlite3BtreeClose();
        *(undefined8 *)(lVar6 + 0x28) = 0;
      }
      if (2 < *(int *)(param_1 + 0x28)) {
        lVar7 = 0;
        lVar6 = 2;
        do {
          lVar5 = *(long *)(param_1 + 0x20) + lVar7;
          if (*(long *)(lVar5 + 0x48) != 0) {
            sqlite3BtreeClose();
            *(undefined8 *)(lVar5 + 0x48) = 0;
            *(undefined8 *)(lVar5 + 0x58) = 0;
          }
          lVar6 = lVar6 + 1;
          lVar7 = lVar7 + 0x20;
        } while (lVar6 < *(int *)(param_1 + 0x28));
      }
    }
  }
  if (*(long *)(*(long *)(param_1 + 0x20) + 0x38) != 0) {
    sqlite3SchemaClear();
  }
  lVar6 = *(long *)(param_1 + 0x240);
  if (lVar6 != 0) {
    lVar7 = *(long *)(param_1 + 8);
    *(undefined8 *)(param_1 + 0x240) = 0;
    for (; lVar7 != 0; lVar7 = *(long *)(lVar7 + 0x10)) {
      *(ushort *)(lVar7 + 0xce) = *(ushort *)(lVar7 + 0xce) & 0xfffc | 1;
    }
    do {
      lVar6 = *(long *)(lVar6 + 0x28);
      sqlite3VtabUnlock();
    } while (lVar6 != 0);
  }
  sqlite3CollapseDatabaseArray(param_1);
  plVar8 = *(long **)(param_1 + 0x250);
  if (plVar8 == (long *)0x0) {
    plVar8 = (long *)0x0;
  }
  else {
    do {
      puVar3 = (undefined8 *)plVar8[2];
      do {
        functionDestroy(param_1,puVar3);
        puVar9 = (undefined8 *)puVar3[2];
        if (*(long *)(param_1 + 0x2f8) == 0) {
          if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) {
            if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
              if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0103aec4;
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
LAB_0103aec4:
            if (sqlite3Config != 0) {
              iVar1 = (*DAT_01118580)(puVar3);
              sqlite3Stat = sqlite3Stat - iVar1;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar3);
          }
        }
        else {
          measureAllocationSize(param_1,puVar3);
        }
        puVar3 = puVar9;
      } while (puVar9 != (undefined8 *)0x0);
      plVar8 = (long *)*plVar8;
    } while (plVar8 != (long *)0x0);
    plVar8 = *(long **)(param_1 + 0x250);
  }
  lVar6 = *(long *)(param_1 + 600);
  *(undefined8 *)(param_1 + 0x250) = 0;
  if (lVar6 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(lVar6);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar6);
  }
  *(undefined8 *)(param_1 + 600) = 0;
  *(undefined4 *)(param_1 + 0x248) = 0;
  while (plVar8 != (long *)0x0) {
    lVar6 = *plVar8;
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(plVar8);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar8);
    plVar8 = (long *)lVar6;
  }
  plVar8 = *(long **)(param_1 + 0x268);
  *(undefined4 *)(param_1 + 0x24c) = 0;
  if (plVar8 == (long *)0x0) {
    plVar8 = (long *)0x0;
  }
  else {
    do {
      puVar3 = (undefined8 *)plVar8[2];
      if ((code *)puVar3[4] != (code *)0x0) {
        (*(code *)puVar3[4])(puVar3[2]);
      }
      if ((code *)puVar3[9] != (code *)0x0) {
        (*(code *)puVar3[9])(puVar3[7]);
      }
      if ((code *)puVar3[0xe] != (code *)0x0) {
        (*(code *)puVar3[0xe])(puVar3[0xc]);
      }
      if (*(long *)(param_1 + 0x2f8) == 0) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) {
          if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0103b044;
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
LAB_0103b044:
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(puVar3);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar3);
        }
      }
      else {
        measureAllocationSize(param_1,puVar3);
      }
      plVar8 = (long *)*plVar8;
    } while (plVar8 != (long *)0x0);
    plVar8 = *(long **)(param_1 + 0x268);
  }
  lVar6 = *(long *)(param_1 + 0x270);
  *(undefined8 *)(param_1 + 0x268) = 0;
  if (lVar6 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(lVar6);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar6);
  }
  *(undefined8 *)(param_1 + 0x270) = 0;
  *(undefined4 *)(param_1 + 0x260) = 0;
  while (plVar8 != (long *)0x0) {
    lVar6 = *plVar8;
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(plVar8);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar8);
    plVar8 = (long *)lVar6;
  }
  plVar8 = *(long **)(param_1 + 0x220);
  *(undefined4 *)(param_1 + 0x264) = 0;
  if (plVar8 == (long *)0x0) {
    plVar8 = (long *)0x0;
  }
  else {
    do {
      lVar7 = plVar8[2];
      lVar6 = *(long *)(lVar7 + 0x28);
      if (lVar6 != 0) {
        lVar5 = *(long *)(param_1 + 0x2f8);
        *(uint *)(lVar6 + 0x30) = *(uint *)(lVar6 + 0x30) | 0x4000;
        if ((lVar5 != 0) ||
           (iVar1 = *(int *)(lVar6 + 0x2c) + -1, *(int *)(lVar6 + 0x2c) = iVar1, iVar1 == 0)) {
          deleteTable(param_1);
        }
        *(undefined8 *)(lVar7 + 0x28) = 0;
      }
      sqlite3VtabModuleUnref(param_1,lVar7);
      plVar8 = (long *)*plVar8;
    } while (plVar8 != (long *)0x0);
    plVar8 = *(long **)(param_1 + 0x220);
  }
  lVar6 = *(long *)(param_1 + 0x228);
  *(undefined8 *)(param_1 + 0x220) = 0;
  if (lVar6 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(lVar6);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar6);
  }
  *(undefined8 *)(param_1 + 0x228) = 0;
  *(undefined4 *)(param_1 + 0x218) = 0;
  while (plVar8 != (long *)0x0) {
    lVar6 = *plVar8;
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(plVar8);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar8);
    plVar8 = (long *)lVar6;
  }
  *(undefined4 *)(param_1 + 0x21c) = 0;
  *(undefined4 *)(param_1 + 0x50) = 0;
  if (*(long *)(param_1 + 0x188) == 0) {
    uVar2 = 0;
  }
  else {
    sqlite3ErrorFinish(param_1,0);
    uVar2 = *(undefined8 *)(param_1 + 0x188);
  }
  sqlite3ValueFree(uVar2);
  puVar3 = *(undefined8 **)(*(long *)(param_1 + 0x20) + 0x38);
  *(undefined1 *)(param_1 + 0x6d) = 0xd5;
  if (puVar3 == (undefined8 *)0x0) goto LAB_0103b314;
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1);
    goto LAB_0103b314;
  }
  if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) {
    if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
      if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0103b2b8;
      uVar2 = *(undefined8 *)(param_1 + 0x1c0);
      *(undefined8 **)(param_1 + 0x1c0) = puVar3;
    }
    else {
      uVar2 = *(undefined8 *)(param_1 + 0x1d0);
      *(undefined8 **)(param_1 + 0x1d0) = puVar3;
    }
    *puVar3 = uVar2;
  }
  else {
LAB_0103b2b8:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(puVar3);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar3);
  }
LAB_0103b314:
  if (*(code **)(param_1 + 0x148) != (code *)0x0) {
    (**(code **)(param_1 + 0x148))(*(undefined8 *)(param_1 + 0x140));
  }
  *(undefined1 *)(param_1 + 0x6d) = 0xce;
  if ((*(char *)(param_1 + 0x1a0) != '\0') && (lVar6 = *(long *)(param_1 + 0x1e0), lVar6 != 0)) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(lVar6);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar6);
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0103b3bc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

