
void sqlite3FinishTrigger(long *param_1,long param_2,undefined8 *param_3)

{
  char cVar1;
  long lVar2;
  char *__s;
  int *piVar3;
  long lVar4;
  int iVar5;
  int iVar6;
  size_t sVar7;
  undefined8 *puVar8;
  undefined8 uVar9;
  long lVar10;
  long lVar11;
  undefined8 *puVar12;
  long *plVar13;
  long lVar14;
  long in_FS_OFFSET;
  bool bVar15;
  byte bVar16;
  long local_178;
  int local_16c;
  char *local_138;
  uint local_130;
  long *local_128;
  long *plStack_120;
  code *local_118;
  code *pcStack_110;
  code *local_108;
  undefined4 local_100;
  undefined2 local_fc;
  long **local_f8;
  undefined8 local_f0;
  undefined1 local_e8;
  undefined8 local_e0;
  char *local_d8;
  char **local_d0;
  undefined8 local_c8 [5];
  long local_a0;
  long local_40;
  
  bVar16 = 0;
  lVar2 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  puVar12 = (undefined8 *)param_1[0x29];
  param_1[0x29] = 0;
  local_178 = param_2;
  if ((int)param_1[6] == 0) {
    if (puVar12 == (undefined8 *)0x0) goto LAB_004aba43;
    __s = (char *)*puVar12;
    lVar10 = puVar12[5];
    if (lVar10 == 0) {
      bVar15 = false;
      local_16c = -0x8000;
      lVar14 = -0x100000;
      lVar11 = *(long *)(lVar2 + 0x20);
    }
    else {
      lVar11 = *(long *)(lVar2 + 0x20);
      local_16c = 0;
      if (lVar10 == *(long *)(lVar11 + 0x18)) {
        bVar15 = false;
        lVar14 = 0;
      }
      else {
        lVar4 = 0x20;
        do {
          lVar14 = lVar4;
          local_16c = local_16c + 1;
          lVar4 = lVar14 + 0x20;
        } while (lVar10 != *(long *)(lVar11 + 0x18 + lVar14));
        bVar15 = local_16c == 1;
      }
    }
    puVar12[7] = param_2;
    for (lVar10 = param_2; lVar10 != 0; lVar10 = *(long *)(lVar10 + 0x50)) {
      *(undefined8 **)(lVar10 + 8) = puVar12;
    }
    local_130 = 0;
    local_138 = __s;
    if (__s != (char *)0x0) {
      sVar7 = strlen(__s);
      local_130 = (uint)sVar7 & 0x3fffffff;
    }
    local_e0 = *(undefined8 *)(lVar11 + lVar14);
    local_f0 = ((undefined8 *)(lVar11 + lVar14))[3];
    local_d8 = "trigger";
    local_d0 = &local_138;
    local_100 = 0;
    local_108 = sqlite3WalkWinDefnDummyCallback;
    local_fc = 0;
    local_f8 = &local_128;
    local_118 = fixExprCb;
    pcStack_110 = fixSelectCb;
    local_128 = param_1;
    plStack_120 = param_1;
    local_e8 = bVar15;
    if (param_2 != 0) {
      do {
        iVar5 = sqlite3WalkSelect(&plStack_120,*(undefined8 *)(local_178 + 0x10));
        if (iVar5 != 0) goto LAB_004aba20;
        if (*(long *)(local_178 + 0x28) != 0) {
          iVar5 = walkExpr(&plStack_120);
          if (iVar5 != 0) goto LAB_004aba20;
        }
        piVar3 = *(int **)(local_178 + 0x30);
        if ((piVar3 != (int *)0x0) && (iVar5 = *piVar3, 0 < iVar5)) {
          plVar13 = (long *)(piVar3 + 2);
          do {
            if (*plVar13 != 0) {
              iVar6 = walkExpr(&plStack_120);
              if (iVar6 != 0) goto LAB_004aba20;
            }
            plVar13 = plVar13 + 3;
          } while ((long *)(piVar3 + (ulong)(iVar5 - 1) * 6 + 8) != plVar13);
        }
        lVar10 = *(long *)(local_178 + 0x20);
        if (lVar10 != 0) {
          puVar8 = local_c8;
          for (lVar11 = 0x10; lVar11 != 0; lVar11 = lVar11 + -1) {
            *puVar8 = 0;
            puVar8 = puVar8 + (ulong)bVar16 * -2 + 1;
          }
          local_a0 = lVar10;
          iVar5 = sqlite3WalkSelect(&plStack_120);
          if (iVar5 != 0) goto LAB_004aba20;
        }
        for (puVar8 = *(undefined8 **)(local_178 + 0x40); puVar8 != (undefined8 *)0x0;
            puVar8 = (undefined8 *)puVar8[4]) {
          piVar3 = (int *)*puVar8;
          if ((piVar3 != (int *)0x0) && (iVar5 = *piVar3, 0 < iVar5)) {
            plVar13 = (long *)(piVar3 + 2);
            do {
              if (*plVar13 != 0) {
                iVar6 = walkExpr(&plStack_120);
                if (iVar6 != 0) goto LAB_004aba20;
              }
              plVar13 = plVar13 + 3;
            } while ((long *)(piVar3 + (ulong)(iVar5 - 1) * 6 + 8) != plVar13);
          }
          if (puVar8[1] != 0) {
            iVar5 = walkExpr(&plStack_120);
            if (iVar5 != 0) goto LAB_004aba20;
          }
          piVar3 = (int *)puVar8[2];
          if ((piVar3 != (int *)0x0) && (iVar5 = *piVar3, 0 < iVar5)) {
            plVar13 = (long *)(piVar3 + 2);
            do {
              if (*plVar13 != 0) {
                iVar6 = walkExpr(&plStack_120);
                if (iVar6 != 0) goto LAB_004aba20;
              }
              plVar13 = plVar13 + 3;
            } while (plVar13 != (long *)(piVar3 + (ulong)(iVar5 - 1) * 6 + 8));
          }
          if (puVar8[3] != 0) {
            iVar5 = walkExpr(&plStack_120);
            if (iVar5 != 0) goto LAB_004aba20;
          }
        }
        local_178 = *(long *)(local_178 + 0x50);
      } while (local_178 != 0);
    }
    if (puVar12[3] == 0) {
LAB_004aba7a:
      cVar1 = *(char *)(lVar2 + 0xc5);
      if (*(byte *)((long)param_1 + 0x10c) < 2) {
        if (cVar1 == '\0') {
          lVar10 = param_1[2];
          if (lVar10 == 0) {
            if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
              *(undefined1 *)((long)param_1 + 0x23) = 1;
            }
            lVar10 = sqlite3VdbeCreate(param_1);
            if (lVar10 == 0) goto LAB_004aba20;
          }
          sqlite3BeginWriteOperation(param_1,0,local_16c);
          lVar11 = sqlite3DbStrNDup(lVar2,*param_3,*(undefined4 *)(param_3 + 1));
          sqlite3NestedParse(param_1,
                             "INSERT INTO %Q.sqlite_master VALUES(\'trigger\',%Q,%Q,0,\'CREATE TRIGGER %q\')"
                             ,*(undefined8 *)(*(long *)(lVar2 + 0x20) + lVar14),__s,puVar12[1],
                             lVar11);
          if (lVar11 != 0) {
            sqlite3DbFreeNN(lVar2,lVar11);
          }
          sqlite3ChangeCookie_isra_0(*param_1,param_1[2],local_16c);
          uVar9 = sqlite3MPrintf(lVar2,"type=\'trigger\' AND name=\'%q\'",__s);
          sqlite3VdbeAddParseSchemaOp(lVar10,local_16c,uVar9,0);
          if (*(char *)(lVar2 + 0xc5) == '\0') goto LAB_004aba20;
        }
LAB_004abab9:
        puVar8 = (undefined8 *)
                 sqlite3HashInsert(*(long *)(*(long *)(lVar2 + 0x20) + 0x18 + lVar14) + 0x38,__s,
                                   puVar12);
        if (puVar8 != (undefined8 *)0x0) {
          sqlite3OomFault(lVar2);
          puVar12 = puVar8;
          goto LAB_004aba20;
        }
        if (puVar12[5] == puVar12[6]) {
          lVar10 = findElementWithHash(puVar12[6] + 8,puVar12[1],0);
          lVar10 = *(long *)(lVar10 + 0x10);
          puVar12[8] = *(undefined8 *)(lVar10 + 0x58);
          *(undefined8 **)(lVar10 + 0x58) = puVar12;
        }
      }
      else {
        param_1[0x29] = (long)puVar12;
        if (cVar1 != '\0') {
          puVar12 = (undefined8 *)0x0;
          goto LAB_004abab9;
        }
      }
      local_178 = 0;
      goto LAB_004aba43;
    }
    iVar5 = walkExpr(&plStack_120);
    if (iVar5 == 0) goto LAB_004aba7a;
LAB_004aba20:
    local_178 = 0;
  }
  else if (puVar12 == (undefined8 *)0x0) goto LAB_004aba43;
  if (*(char *)((long)puVar12 + 0x12) == '\0') {
    sqlite3DeleteTrigger_part_0(lVar2,puVar12);
  }
LAB_004aba43:
  sqlite3DeleteTriggerStep(lVar2,local_178);
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

