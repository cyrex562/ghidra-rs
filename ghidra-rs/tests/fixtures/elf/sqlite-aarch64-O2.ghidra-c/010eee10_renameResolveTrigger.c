
/* WARNING: Removing unreachable block (ram,0x010ef114) */
/* WARNING: Removing unreachable block (ram,0x010eef24) */

ulong renameResolveTrigger(long *param_1)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  ulong uVar4;
  int *piVar5;
  long *plVar6;
  long lVar7;
  long *plVar8;
  long lVar9;
  long lVar10;
  long lVar11;
  long lVar12;
  undefined8 *puVar13;
  long *local_c8;
  int *local_c0;
  undefined8 *puStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  ulong local_a0;
  undefined8 uStack_98;
  long *local_90;
  code *pcStack_88;
  code *local_80;
  undefined8 uStack_78;
  long **local_68;
  
  lVar12 = param_1[0x29];
  lVar11 = *param_1;
  uStack_a8 = 0;
  local_b0 = 0;
  uStack_98 = 0;
  local_a0 = 0;
  puStack_b8 = (undefined8 *)0x0;
  local_c0 = (int *)0x0;
  if (*(long *)(lVar12 + 0x30) == 0) {
    lVar7 = -0x8000;
  }
  else {
    lVar7 = -0x100000000;
    plVar8 = (long *)(*(long *)(lVar11 + 0x20) + 0x18);
    do {
      lVar10 = *plVar8;
      lVar7 = lVar7 + 0x100000000;
      plVar8 = plVar8 + 4;
    } while (lVar10 != *(long *)(lVar12 + 0x30));
    lVar7 = lVar7 >> 0x20;
  }
  local_c8 = param_1;
  lVar7 = sqlite3FindTable(lVar11,*(undefined8 *)(lVar12 + 8),
                           *(undefined8 *)(*(long *)(lVar11 + 0x20) + lVar7 * 0x20));
  param_1[0x15] = lVar7;
  *(undefined1 *)((long)param_1 + 0xc4) = *(undefined1 *)(lVar12 + 0x10);
  if ((lVar7 == 0) || (uVar4 = sqlite3ViewGetColumnNames(param_1,lVar7), (int)uVar4 == 0)) {
    lVar7 = *(long *)(lVar12 + 0x18);
    if (lVar7 == 0) {
      uVar4 = 0;
LAB_010eef88:
      lVar12 = *(long *)(lVar12 + 0x38);
      do {
        if (lVar12 == 0) {
          return uVar4;
        }
        if (((*(long *)(lVar12 + 0x10) != 0) &&
            (sqlite3SelectPrep(param_1,*(long *)(lVar12 + 0x10),&local_c8), (int)param_1[6] != 0))
           && (*(uint *)(param_1 + 3) != 0)) {
          return (ulong)*(uint *)(param_1 + 3);
        }
        if (*(long *)(lVar12 + 0x18) == 0) {
          uVar4 = 0;
        }
        else {
          piVar5 = (int *)sqlite3TriggerStepSrc(param_1,lVar12);
          if (piVar5 == (int *)0x0) {
            return 7;
          }
          if (*piVar5 < 1) {
LAB_010ef0fc:
            if (*(char *)(lVar11 + 99) == '\0') {
              lVar7 = *(long *)(lVar12 + 0x28);
              local_c0 = piVar5;
              if (lVar7 == 0) {
LAB_010ef1e0:
                uVar2 = sqlite3ResolveExprListNames(&local_c8,*(undefined8 *)(lVar12 + 0x30));
                puVar13 = *(undefined8 **)(lVar12 + 0x40);
                if ((puVar13 != (undefined8 *)0x0) && (uVar2 == 0)) {
                  local_a0 = CONCAT44(local_a0._4_4_,0x200);
                  puVar13[8] = piVar5;
                  puStack_b8 = puVar13;
                  uVar2 = sqlite3ResolveExprListNames(&local_c8,*puVar13);
                  if ((uVar2 == 0) &&
                     (uVar2 = sqlite3ResolveExprListNames(&local_c8,puVar13[2]), uVar2 == 0)) {
                    iVar3 = sqlite3ResolveExprNames(&local_c8,puVar13[3]);
                    if (iVar3 == 0) {
                      uVar2 = sqlite3ResolveExprNames(&local_c8,puVar13[1]);
                    }
                    else {
                      uVar2 = 1;
                    }
                  }
                  local_a0 = local_a0 & 0xffffffff00000000;
                }
              }
              else {
                uVar2 = (uint)local_a0;
                local_90 = local_c8;
                pcStack_88 = resolveExprStep;
                local_68 = &local_c8;
                uVar4 = local_a0 & 0x80000;
                local_a0 = local_a0 & 0xfffffffff7ff6fef;
                local_80 = resolveSelectStep;
                if (uVar4 != 0) {
                  local_80 = (code *)0x0;
                }
                uStack_78 = 0;
                iVar3 = *(int *)((long)local_c8 + 0x114) + *(int *)(lVar7 + 0x28);
                *(int *)((long)local_c8 + 0x114) = iVar3;
                if (*(int *)(*local_c8 + 0x94) < iVar3) {
                  sqlite3ErrorMsg(local_c8,"Expression tree is too large (maximum depth %d)");
                }
                else {
                  walkExpr(&local_90,lVar7);
                  *(int *)((long)local_90 + 0x114) =
                       *(int *)((long)local_90 + 0x114) - *(int *)(lVar7 + 0x28);
                  *(uint *)(lVar7 + 4) = *(uint *)(lVar7 + 4) | (uint)local_a0 & 0x8010;
                  local_a0 = CONCAT44(local_a0._4_4_,(uint)local_a0 | uVar2 & 0x8009010);
                  if ((uStack_a8._4_4_ < 1) && ((int)local_90[6] < 1)) goto LAB_010ef1e0;
                }
LAB_010eefa8:
                uVar2 = 1;
              }
            }
            else {
              uVar2 = 7;
            }
          }
          else {
            lVar7 = 0;
            do {
              plVar8 = (long *)(piVar5 + lVar7 * 0x1c + 2);
              iVar3 = *(int *)((long)param_1 + 0x34);
              *(int *)((long)param_1 + 0x34) = iVar3 + 1;
              *(int *)(plVar8 + 8) = iVar3;
              if (plVar8[5] == 0) {
                if (*plVar8 == 0) {
                  plVar6 = plVar8 + 1;
                }
                else {
                  lVar10 = -0x100000000;
                  plVar6 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
                  do {
                    lVar9 = *plVar6;
                    lVar10 = lVar10 + 0x100000000;
                    plVar6 = plVar6 + 4;
                  } while (lVar9 != *plVar8);
                  plVar6 = (long *)(*(long *)(*param_1 + 0x20) + (lVar10 >> 0x1b));
                }
                lVar10 = sqlite3LocateTable(param_1,0,plVar8[2],*plVar6);
                plVar8[4] = lVar10;
                if (lVar10 == 0) goto LAB_010eefa8;
                *(int *)(lVar10 + 0x2c) = *(int *)(lVar10 + 0x2c) + 1;
                uVar2 = sqlite3ViewGetColumnNames(param_1,lVar10);
                if (uVar2 != 0) break;
              }
              else {
                sqlite3SelectPrep(param_1,plVar8[5],0);
                sqlite3ExpandSubquery(param_1,plVar8);
                sqlite3SelectPrep(param_1,*(undefined8 *)
                                           (*(long *)(lVar12 + 0x20) + lVar7 * 0x70 + -0x40),0);
                uVar2 = 0;
              }
              lVar7 = lVar7 + 1;
            } while (lVar7 < *piVar5);
            if (uVar2 == 0) goto LAB_010ef0fc;
          }
          uVar4 = (ulong)uVar2;
          local_c0 = (int *)0x0;
          sqlite3SrcListDelete(lVar11,piVar5);
          if (uVar2 != 0) {
            return uVar4;
          }
        }
        lVar12 = *(long *)(lVar12 + 0x50);
      } while( true );
    }
    local_68 = &local_c8;
    local_a0 = local_a0 & 0xffffffff00000000;
    pcStack_88 = resolveExprStep;
    local_80 = resolveSelectStep;
    uStack_78 = 0;
    iVar3 = *(int *)((long)param_1 + 0x114) + *(int *)(lVar7 + 0x28);
    *(int *)((long)param_1 + 0x114) = iVar3;
    local_90 = param_1;
    if (*(int *)(*param_1 + 0x94) < iVar3) {
      sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
      uVar4 = 1;
    }
    else {
      walkExpr(&local_90,lVar7);
      *(int *)((long)local_90 + 0x114) = *(int *)((long)local_90 + 0x114) - *(int *)(lVar7 + 0x28);
      *(uint *)(lVar7 + 4) = *(uint *)(lVar7 + 4) | (uint)local_a0 & 0x8010;
      if (uStack_a8._4_4_ < 1) {
        bVar1 = 0 < (int)local_90[6];
        uVar4 = (ulong)bVar1;
        if (!bVar1) goto LAB_010eef88;
      }
      else {
        uVar4 = 1;
      }
    }
  }
  return uVar4;
}

