
ulong getPageNormal(long param_1,ulong param_2,undefined8 *param_3,ulong param_4)

{
  int *piVar1;
  size_t __n;
  long *plVar2;
  uint uVar3;
  long lVar4;
  long lVar5;
  ulong uVar6;
  long *plVar7;
  int iVar8;
  
  uVar3 = (uint)param_2;
  if (uVar3 == 0) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xe31f,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    return 0xb;
  }
  lVar4 = (*DAT_004d9240)(*(undefined8 *)(*(long *)(param_1 + 0x118) + 0x40),param_2,
                          *(byte *)(*(long *)(param_1 + 0x118) + 0x2d) & 3);
  if (lVar4 == 0) {
    lVar4 = *(long *)(param_1 + 0x118);
    if (*(char *)(lVar4 + 0x2d) == '\x02') {
      uVar6 = 7;
      goto LAB_004532ec;
    }
    iVar8 = (*DAT_004d9238)(*(undefined8 *)(lVar4 + 0x40));
    if (*(int *)(lVar4 + 0x20) < iVar8) {
      lVar5 = *(long *)(lVar4 + 0x10);
      if (lVar5 != 0) {
        do {
          if ((*(short *)(lVar5 + 0x36) == 0) && ((*(byte *)(lVar5 + 0x34) & 8) == 0)) {
            *(long *)(lVar4 + 0x10) = lVar5;
            goto LAB_00453270;
          }
          lVar5 = *(long *)(lVar5 + 0x40);
        } while (lVar5 != 0);
        *(undefined8 *)(lVar4 + 0x10) = 0;
      }
      for (lVar5 = *(long *)(lVar4 + 8); lVar5 != 0; lVar5 = *(long *)(lVar5 + 0x40)) {
        if (*(short *)(lVar5 + 0x36) == 0) goto LAB_00453270;
      }
    }
    goto LAB_004532a0;
  }
LAB_004530f4:
  plVar7 = *(long **)(lVar4 + 8);
  if (*plVar7 == 0) {
    plVar7 = (long *)pcacheFetchFinishWithInit
                               (*(long *)(param_1 + 0x118),param_2 & 0xffffffff,lVar4);
  }
  else {
    piVar1 = (int *)(*(long *)(param_1 + 0x118) + 0x18);
    *piVar1 = *piVar1 + 1;
    *(short *)((long)plVar7 + 0x36) = *(short *)((long)plVar7 + 0x36) + 1;
  }
  *param_3 = plVar7;
  if ((plVar7[5] != 0) && ((param_4 & 1) == 0)) {
    *(int *)(param_1 + 0xf0) = *(int *)(param_1 + 0xf0) + 1;
    return 0;
  }
  __n = *(size_t *)(param_1 + 0xc0);
  if ((int)((long)sqlite3PendingByte / (long)__n) + 1U == uVar3) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xe33f,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar3 = 0xb;
  }
  else {
    plVar2 = *(long **)(param_1 + 0x48);
    plVar7[5] = param_1;
    if ((*plVar2 == 0) || (*(uint *)(param_1 + 0x20) < uVar3)) {
      if (uVar3 <= *(uint *)(param_1 + 0xbc)) {
        if ((param_4 & 1) == 0) {
          memset((void *)plVar7[1],0,__n);
          return 0;
        }
LAB_00453173:
        if (sqlite3Hooks != (code *)0x0) {
          (*sqlite3Hooks)();
        }
        if (uVar3 <= *(uint *)(param_1 + 0x24)) {
          sqlite3BitvecSet(*(undefined8 *)(param_1 + 0x40));
        }
        lVar4 = 0;
        iVar8 = 0;
        if (0 < *(int *)(param_1 + 0x80)) {
          do {
            lVar5 = *(long *)(param_1 + 0x78) + lVar4;
            if (uVar3 <= *(uint *)(lVar5 + 0x18)) {
              sqlite3BitvecSet(*(undefined8 *)(lVar5 + 0x10));
            }
            iVar8 = iVar8 + 1;
            lVar4 = lVar4 + 0x38;
          } while (iVar8 < *(int *)(param_1 + 0x80));
        }
        if (DAT_004db888 != (code *)0x0) {
          (*DAT_004db888)();
        }
        memset((void *)plVar7[1],0,*(size_t *)(param_1 + 0xc0));
        return 0;
      }
    }
    else {
      if ((param_4 & 1) == 0) {
        *(int *)(param_1 + 0xf4) = *(int *)(param_1 + 0xf4) + 1;
        uVar3 = readDbPage(plVar7);
        if (uVar3 == 0) {
          return 0;
        }
        goto LAB_004532d5;
      }
      if (uVar3 <= *(uint *)(param_1 + 0xbc)) goto LAB_00453173;
    }
    uVar3 = 0xd;
  }
LAB_004532d5:
  sqlite3PcacheDrop(plVar7);
  lVar4 = *(long *)(param_1 + 0x118);
  uVar6 = (ulong)uVar3;
LAB_004532ec:
  if (*(int *)(lVar4 + 0x18) == 0) {
    pagerUnlockAndRollback(param_1);
    uVar6 = uVar6 & 0xffffffff;
  }
  *param_3 = 0;
  return uVar6;
LAB_00453270:
  uVar6 = (**(code **)(lVar4 + 0x30))(*(undefined8 *)(lVar4 + 0x38));
  if (((int)uVar6 != 0) && ((int)uVar6 != 5)) {
    lVar4 = *(long *)(param_1 + 0x118);
    goto LAB_004532ec;
  }
LAB_004532a0:
  lVar4 = (*DAT_004d9240)(*(undefined8 *)(lVar4 + 0x40),param_2 & 0xffffffff,2);
  if (lVar4 == 0) {
    lVar4 = *(long *)(param_1 + 0x118);
    uVar6 = 7;
    goto LAB_004532ec;
  }
  goto LAB_004530f4;
}

