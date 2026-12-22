
void sqlite3VtabFinishParse(long *param_1,undefined8 *param_2)

{
  long *plVar1;
  long lVar2;
  long lVar3;
  char *__s;
  int *piVar4;
  long *plVar5;
  undefined8 *puVar6;
  int iVar7;
  undefined8 uVar8;
  long *plVar9;
  long lVar10;
  undefined8 *puVar11;
  long lVar12;
  size_t sVar13;
  long lVar14;
  long *plVar15;
  ulong uVar16;
  ulong local_58;
  
  plVar1 = (long *)param_1[0x27];
  if (plVar1 != (long *)0x0) {
    lVar2 = *param_1;
    if (param_1[0x2b] != 0) {
      uVar8 = sqlite3DbStrNDup(lVar2,param_1[0x2b],(long)(int)param_1[0x2c]);
      addModuleArgument(param_1,param_1[0x27],uVar8);
    }
    param_1[0x2b] = 0;
    if (0 < (int)plVar1[8]) {
      if (*(char *)(lVar2 + 0xc5) == '\0') {
        plVar9 = (long *)param_1[0x14];
        if ((long *)param_1[0x14] == (long *)0x0) {
          plVar9 = param_1;
        }
        *(undefined1 *)((long)plVar9 + 0x21) = 1;
        if (param_2 != (undefined8 *)0x0) {
          *(int *)(param_1 + 0x1e) = ((int)*param_2 - (int)param_1[0x1d]) + *(int *)(param_2 + 1);
        }
        lVar10 = sqlite3MPrintf(lVar2,"CREATE VIRTUAL TABLE %T",param_1 + 0x1d);
        lVar12 = plVar1[0xc];
        puVar11 = *(undefined8 **)(lVar2 + 0x20);
        if (lVar12 == 0) {
          local_58 = -0x100000;
          puVar11 = puVar11 + -0x20000;
          uVar16 = 0xffff8000;
        }
        else if (lVar12 == puVar11[3]) {
          local_58 = 0;
          uVar16 = 0;
        }
        else {
          uVar16 = 1;
          puVar6 = puVar11;
          do {
            local_58 = uVar16;
            puVar11 = puVar6 + 4;
            plVar9 = puVar6 + 7;
            uVar16 = local_58 + 1;
            puVar6 = puVar11;
          } while (lVar12 != *plVar9);
          uVar16 = local_58 & 0xffffffff;
          local_58 = local_58 << 5;
        }
        sqlite3NestedParse(param_1,
                           "UPDATE %Q.sqlite_master SET type=\'table\', name=%Q, tbl_name=%Q, rootpage=0, sql=%Q WHERE rowid=#%d"
                           ,*puVar11,*plVar1,*plVar1,lVar10,(int)param_1[0xf]);
        lVar12 = param_1[2];
        lVar14 = lVar12;
        if (lVar12 == 0) {
          if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
            *(undefined1 *)((long)param_1 + 0x23) = 1;
          }
          lVar14 = sqlite3VdbeCreate(param_1);
          lVar12 = param_1[2];
        }
        sqlite3VdbeAddOp3(lVar12,0x62,uVar16,1,
                          **(int **)(*(long *)(*param_1 + 0x20) + 0x18 + local_58) + 1);
        iVar7 = *(int *)(lVar14 + 0x98);
        lVar12 = (long)iVar7;
        if (iVar7 < *(int *)(lVar14 + 0x9c)) {
          *(int *)(lVar14 + 0x98) = iVar7 + 1;
          lVar3 = *(long *)(lVar14 + 0x90);
          *(undefined8 *)(lVar3 + lVar12 * 0x18) = 0xa4;
          *(undefined8 *)(lVar3 + 8 + lVar12 * 0x18) = 0;
          *(undefined8 *)(lVar3 + 0x10 + lVar12 * 0x18) = 0;
        }
        else {
          growOp3(lVar14,0xa4,0,0,0);
        }
        uVar8 = sqlite3MPrintf(lVar2,"name=%Q AND sql=%Q",*plVar1,lVar10);
        sqlite3VdbeAddParseSchemaOp(lVar14,uVar16,uVar8,0);
        if (lVar10 != 0) {
          sqlite3DbFreeNN(lVar2,lVar10);
        }
        lVar2 = *plVar1;
        iVar7 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar7;
        sqlite3VdbeLoadString(lVar14,iVar7,lVar2);
        sqlite3VdbeAddOp3(lVar14,0xa9,uVar16,iVar7,0);
        return;
      }
      lVar12 = plVar1[0xc];
      __s = (char *)*plVar1;
      lVar10 = findElementWithHash(lVar2 + 0x218,*(undefined8 *)plVar1[9],0);
      plVar9 = *(long **)(lVar10 + 0x10);
      if ((((plVar9 != (long *)0x0) && (piVar4 = (int *)*plVar9, piVar4 != (int *)0x0)) &&
          (2 < *piVar4)) && (*(long *)(piVar4 + 0x2e) != 0)) {
        if (__s == (char *)0x0) {
          local_58 = 0;
        }
        else {
          sVar13 = strlen(__s);
          local_58 = sVar13 & 0x3fffffff;
        }
        plVar15 = *(long **)(lVar12 + 0x10);
        if (plVar15 != (long *)0x0) {
          do {
            plVar5 = (long *)plVar15[2];
            if ((*(char *)((long)plVar5 + 0x3f) == '\0') &&
               ((*(byte *)((long)plVar5 + 0x31) & 0x10) == 0)) {
              lVar10 = *plVar5;
              lVar14 = *plVar1;
              if (lVar10 == 0) {
                if (lVar14 == 0) goto LAB_004ad0e8;
              }
              else if ((lVar14 != 0) &&
                      (iVar7 = sqlite3_strnicmp_part_0(lVar10,lVar14,local_58), iVar7 == 0)) {
LAB_004ad0e8:
                if ((*(char *)(lVar10 + (int)local_58) == '_') &&
                   (iVar7 = (**(code **)(*plVar9 + 0xb8))(lVar10 + ((int)local_58 + 1)), iVar7 != 0)
                   ) {
                  *(uint *)(plVar5 + 6) = *(uint *)(plVar5 + 6) | 0x1000;
                }
              }
            }
            plVar15 = (long *)*plVar15;
          } while (plVar15 != (long *)0x0);
        }
      }
      lVar12 = sqlite3HashInsert(lVar12 + 8,__s,plVar1);
      if (lVar12 != 0) {
        sqlite3OomFault(lVar2);
        return;
      }
      param_1[0x27] = 0;
    }
  }
  return;
}

