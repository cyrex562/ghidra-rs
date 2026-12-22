
int sqlite3AnalysisLoad(long param_1,int param_2)

{
  long *plVar1;
  long lVar2;
  undefined8 *puVar3;
  int iVar4;
  long *plVar5;
  long lVar6;
  long *plVar7;
  undefined8 *puVar8;
  undefined8 uVar9;
  long in_FS_OFFSET;
  long local_48;
  undefined8 local_40;
  long local_30;
  
  puVar8 = (undefined8 *)((long)param_2 * 0x20 + *(long *)(param_1 + 0x20));
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  lVar2 = puVar8[3];
  puVar3 = *(undefined8 **)(lVar2 + 0x10);
  while (puVar3 != (undefined8 *)0x0) {
    plVar7 = puVar3 + 2;
    puVar3 = (undefined8 *)*puVar3;
    *(uint *)(*plVar7 + 0x30) = *(uint *)(*plVar7 + 0x30) & 0xffffffef;
  }
  plVar7 = *(long **)(lVar2 + 0x28);
  plVar5 = plVar7;
  local_48 = param_1;
  if (plVar7 == (long *)0x0) {
    uVar9 = *puVar8;
    iVar4 = 0;
    local_40 = uVar9;
    lVar6 = sqlite3FindTable(param_1,"sqlite_stat1",uVar9);
    if ((lVar6 == 0) || (*(char *)(lVar6 + 0x3f) != '\0')) goto LAB_00491221;
LAB_00491280:
    lVar6 = sqlite3MPrintf(param_1,"SELECT tbl,idx,stat FROM %Q.sqlite_stat1",uVar9);
    if (lVar6 != 0) {
      iVar4 = sqlite3_exec(param_1,lVar6,analysisLoader,&local_48,0);
      sqlite3DbFreeNN(param_1,lVar6);
      plVar7 = *(long **)(lVar2 + 0x28);
      goto joined_r0x004912c9;
    }
    plVar7 = *(long **)(lVar2 + 0x28);
    iVar4 = 7;
    if (plVar7 != (long *)0x0) goto LAB_00491200;
  }
  else {
    do {
      plVar1 = plVar5 + 2;
      plVar5 = (long *)*plVar5;
      *(byte *)(*plVar1 + 99) = *(byte *)(*plVar1 + 99) & 0x7f;
    } while (plVar5 != (long *)0x0);
    uVar9 = *puVar8;
    local_40 = uVar9;
    lVar6 = sqlite3FindTable(param_1,"sqlite_stat1",uVar9);
    if ((lVar6 != 0) && (*(char *)(lVar6 + 0x3f) == '\0')) goto LAB_00491280;
    iVar4 = 0;
LAB_00491200:
    do {
      if (-1 < *(char *)(plVar7[2] + 99)) {
        sqlite3DefaultRowEst();
      }
      plVar7 = (long *)*plVar7;
joined_r0x004912c9:
    } while (plVar7 != (long *)0x0);
    if (iVar4 != 7) goto LAB_00491221;
  }
  iVar4 = 7;
  sqlite3OomFault(param_1);
LAB_00491221:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4;
}

