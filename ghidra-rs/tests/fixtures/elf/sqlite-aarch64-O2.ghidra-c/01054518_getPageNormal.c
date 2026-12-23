
int getPageNormal(long param_1,ulong param_2,long *param_3,ulong param_4)

{
  char cVar1;
  short sVar2;
  code *pcVar3;
  int iVar4;
  long lVar5;
  long lVar6;
  uint uVar7;
  long *plVar8;
  long *plVar9;
  
  uVar7 = (uint)param_2;
  if (uVar7 == 0) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xe31f,&DAT_01004379);
    return 0xb;
  }
  lVar5 = (*DAT_01118628)(*(undefined8 *)(*(long *)(param_1 + 0x118) + 0x40),param_2,
                          *(byte *)(*(long *)(param_1 + 0x118) + 0x2d) & 3);
  if (lVar5 == 0) {
    lVar5 = *(long *)(param_1 + 0x118);
    if (*(char *)(lVar5 + 0x2d) != '\x02') {
      iVar4 = (*DAT_01118620)(*(undefined8 *)(lVar5 + 0x40));
      if (*(int *)(lVar5 + 0x20) < iVar4) {
        for (lVar6 = *(long *)(lVar5 + 0x10); lVar6 != 0; lVar6 = *(long *)(lVar6 + 0x40)) {
          if ((*(short *)(lVar6 + 0x36) == 0) && ((*(ushort *)(lVar6 + 0x34) >> 3 & 1) == 0)) {
            *(long *)(lVar5 + 0x10) = lVar6;
            goto LAB_01054638;
          }
        }
        lVar6 = *(long *)(lVar5 + 8);
        *(undefined8 *)(lVar5 + 0x10) = 0;
        for (; lVar6 != 0; lVar6 = *(long *)(lVar6 + 0x40)) {
          if (*(short *)(lVar6 + 0x36) == 0) goto LAB_01054638;
        }
      }
      goto LAB_01054650;
    }
    goto LAB_01054668;
  }
LAB_01054564:
  plVar9 = *(long **)(lVar5 + 8);
  lVar6 = *(long *)(param_1 + 0x118);
  if (*plVar9 == 0) {
    plVar9 = (long *)pcacheFetchFinishWithInit(lVar6,param_2 & 0xffffffff,lVar5);
    *param_3 = (long)plVar9;
  }
  else {
    sVar2 = *(short *)((long)plVar9 + 0x36);
    *(int *)(lVar6 + 0x18) = *(int *)(lVar6 + 0x18) + 1;
    *(short *)((long)plVar9 + 0x36) = sVar2 + 1;
    *param_3 = (long)plVar9;
  }
  if (((param_4 & 1) == 0) && (plVar9[5] != 0)) {
    *(int *)(param_1 + 0xf0) = *(int *)(param_1 + 0xf0) + 1;
    return 0;
  }
  iVar4 = 0;
  if (*(long *)(param_1 + 0xc0) != 0) {
    iVar4 = (int)((long)sqlite3PendingByte / *(long *)(param_1 + 0xc0));
  }
  if (uVar7 == iVar4 + 1U) {
    iVar4 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xe33f,&DAT_01004379);
  }
  else {
    plVar8 = *(long **)(param_1 + 0x48);
    plVar9[5] = param_1;
    if (((*plVar8 == 0) || ((param_4 & 1) != 0)) || (*(uint *)(param_1 + 0x20) < uVar7)) {
      if (uVar7 <= *(uint *)(param_1 + 0xbc)) {
        if ((param_4 & 1) != 0) {
          if (sqlite3Hooks_0 != (code *)0x0) {
            (*sqlite3Hooks_0)();
          }
          if (uVar7 <= *(uint *)(param_1 + 0x24)) {
            sqlite3BitvecSet(*(undefined8 *)(param_1 + 0x40),param_2 & 0xffffffff);
          }
          addToSavepointBitvecs(param_1,param_2 & 0xffffffff);
          if (sqlite3Hooks_1 != (code *)0x0) {
            (*sqlite3Hooks_1)();
          }
        }
        fastMemset((____u8)plVar9[1],0,*(usize *)(param_1 + 0xc0));
        return 0;
      }
      iVar4 = 0xd;
    }
    else {
      *(int *)(param_1 + 0xf4) = *(int *)(param_1 + 0xf4) + 1;
      iVar4 = readDbPage(plVar9);
      if (iVar4 == 0) {
        return 0;
      }
    }
  }
  plVar8 = (long *)plVar9[3];
  if ((*(ushort *)((long)plVar9 + 0x34) >> 1 & 1) != 0) {
    lVar5 = plVar9[8];
    if ((long *)plVar8[2] == plVar9) {
      plVar8[2] = lVar5;
    }
    lVar6 = plVar9[7];
    if (lVar6 == 0) {
      plVar8[1] = lVar5;
      if (lVar5 != 0) goto LAB_010547d8;
      *plVar8 = 0;
      *(undefined1 *)((long)plVar8 + 0x2d) = 2;
    }
    else {
      *(long *)(lVar6 + 0x40) = lVar5;
      if (lVar5 == 0) {
        *plVar8 = lVar6;
      }
      else {
LAB_010547d8:
        *(long *)(lVar5 + 0x38) = lVar6;
      }
    }
  }
  pcVar3 = DAT_01118630;
  lVar5 = *plVar9;
  *(int *)(plVar8 + 3) = (int)plVar8[3] + -1;
  (*pcVar3)(plVar8[8],lVar5,1);
LAB_01054800:
  if (*(int *)(*(long *)(param_1 + 0x118) + 0x18) == 0) {
    cVar1 = *(char *)(param_1 + 0x15);
    if (cVar1 != '\0') {
      if (cVar1 == '\x01') {
        if (*(char *)(param_1 + 8) == '\0') {
          pager_end_transaction(param_1,0,0);
        }
      }
      else if (cVar1 != '\x06') {
        if (sqlite3Hooks_0 != (code *)0x0) {
          (*sqlite3Hooks_0)();
        }
        sqlite3PagerRollback(param_1);
        if (sqlite3Hooks_1 != (code *)0x0) {
          (*sqlite3Hooks_1)();
        }
      }
    }
    pager_unlock(param_1);
  }
  *param_3 = 0;
  return iVar4;
LAB_01054638:
  iVar4 = (**(code **)(lVar5 + 0x30))(*(undefined8 *)(lVar5 + 0x38));
  if ((iVar4 != 5) && (iVar4 != 0)) goto LAB_01054800;
LAB_01054650:
  lVar5 = (*DAT_01118628)(*(undefined8 *)(lVar5 + 0x40),param_2 & 0xffffffff,2);
  if (lVar5 == 0) {
LAB_01054668:
    iVar4 = 7;
    goto LAB_01054800;
  }
  goto LAB_01054564;
}

