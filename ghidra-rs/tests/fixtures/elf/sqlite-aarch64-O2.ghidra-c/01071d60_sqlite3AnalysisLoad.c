
int sqlite3AnalysisLoad(long param_1,int param_2)

{
  long *plVar1;
  short *psVar2;
  int iVar3;
  int iVar4;
  undefined8 *puVar5;
  short sVar6;
  ulong uVar7;
  long lVar8;
  uint uVar9;
  long *plVar10;
  undefined8 uVar11;
  long lVar12;
  ulong uVar13;
  long local_70;
  undefined8 uStack_68;
  
  lVar8 = *(long *)(param_1 + 0x20);
  lVar12 = *(long *)(lVar8 + (long)param_2 * 0x20 + 0x18);
  plVar10 = *(long **)(lVar12 + 0x10);
  while (plVar10 != (long *)0x0) {
    plVar1 = plVar10 + 2;
    plVar10 = (long *)*plVar10;
    *(uint *)(*plVar1 + 0x30) = *(uint *)(*plVar1 + 0x30) & 0xffffffef;
  }
  plVar10 = *(long **)(lVar12 + 0x28);
  if (plVar10 != (long *)0x0) {
    do {
      *(ushort *)(plVar10[2] + 99) = *(ushort *)(plVar10[2] + 99) & 0xff7f;
      plVar10 = (long *)*plVar10;
    } while (plVar10 != (long *)0x0);
    lVar8 = *(long *)(param_1 + 0x20);
  }
  uVar11 = *(undefined8 *)(lVar8 + (long)param_2 * 0x20);
  local_70 = param_1;
  uStack_68 = uVar11;
  lVar8 = sqlite3FindTable(param_1,"sqlite_stat1",uVar11);
  if ((lVar8 == 0) || (*(char *)(lVar8 + 0x3f) != '\0')) {
    iVar3 = 0;
  }
  else {
    puVar5 = (undefined8 *)sqlite3MPrintf(param_1,"SELECT tbl,idx,stat FROM %Q.sqlite_stat1",uVar11)
    ;
    if (puVar5 == (undefined8 *)0x0) {
      iVar3 = 7;
    }
    else {
      iVar3 = sqlite3_exec(param_1,puVar5,analysisLoader,&local_70,0);
      if (*(long *)(param_1 + 0x2f8) == 0) {
        if (puVar5 < *(undefined8 **)(param_1 + 0x1e8)) {
          if (*(undefined8 **)(param_1 + 0x1d8) <= puVar5) {
            uVar11 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar5;
            *puVar5 = uVar11;
            goto LAB_01071e08;
          }
          if (*(undefined8 **)(param_1 + 0x1e0) <= puVar5) {
            uVar11 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar5;
            *puVar5 = uVar11;
            goto LAB_01071e08;
          }
        }
        if (sqlite3Config != 0) {
          iVar4 = (*DAT_01118580)(puVar5);
          sqlite3Stat = sqlite3Stat - iVar4;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar5);
      }
      else {
        measureAllocationSize(param_1,puVar5);
      }
    }
  }
LAB_01071e08:
  for (plVar10 = *(long **)(lVar12 + 0x28); plVar10 != (long *)0x0; plVar10 = (long *)*plVar10) {
    lVar8 = plVar10[2];
    if ((*(ushort *)(lVar8 + 99) >> 7 & 1) == 0) {
      psVar2 = *(short **)(lVar8 + 0x10);
      uVar9 = (uint)*(ushort *)(lVar8 + 0x5e);
      sVar6 = *(short *)(*(long *)(lVar8 + 0x18) + 0x3a);
      if (4 < uVar9) {
        uVar9 = 5;
      }
      uVar13 = (ulong)uVar9;
      if (sVar6 < 99) {
        sVar6 = 99;
        *(undefined2 *)(*(long *)(lVar8 + 0x18) + 0x3a) = 99;
      }
      if (*(long *)(lVar8 + 0x48) != 0) {
        sVar6 = sVar6 + -10;
      }
      *psVar2 = sVar6;
      memcpyFast((____u8)(psVar2 + 1),sqlite3DefaultRowEst_aVal,(uVar13 & 0x7fff) << 1);
      uVar7 = (ulong)*(ushort *)(lVar8 + 0x5e);
      if (uVar9 < *(ushort *)(lVar8 + 0x5e)) {
        do {
          psVar2[uVar13 + 1] = 0x17;
          uVar13 = uVar13 + 1;
          uVar7 = (ulong)*(ushort *)(lVar8 + 0x5e);
        } while (uVar13 < uVar7);
      }
      if (*(char *)(lVar8 + 0x62) != '\0') {
        psVar2[uVar7] = 0;
      }
    }
  }
  if (((iVar3 == 7) && (*(char *)(param_1 + 99) == '\0')) && (*(char *)(param_1 + 100) == '\0')) {
    *(undefined1 *)(param_1 + 99) = 1;
    if (0 < *(int *)(param_1 + 0xdc)) {
      *(undefined4 *)(param_1 + 400) = 1;
    }
    *(undefined2 *)(param_1 + 0x19c) = 0;
    *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
    if (*(long *)(param_1 + 0x158) != 0) {
      *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
    }
  }
  return iVar3;
}

