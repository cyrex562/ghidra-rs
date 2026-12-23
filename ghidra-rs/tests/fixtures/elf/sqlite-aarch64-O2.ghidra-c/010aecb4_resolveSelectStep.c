
undefined4 resolveSelectStep(undefined8 *param_1,long param_2)

{
  uint uVar1;
  ushort uVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  char *pcVar6;
  undefined4 uVar7;
  long lVar8;
  int *piVar9;
  long *plVar10;
  long *plVar11;
  long **pplVar12;
  long lVar13;
  long lVar14;
  int *piVar15;
  long lVar16;
  long lVar17;
  long lVar18;
  long *local_c8;
  int *local_c0;
  undefined8 uStack_b8;
  long **local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  long local_98;
  long *local_90;
  code *pcStack_88;
  code *local_80;
  undefined8 uStack_78;
  long **local_68;
  
  if ((*(uint *)(param_2 + 4) >> 2 & 1) != 0) {
    return 1;
  }
  plVar11 = (long *)*param_1;
  pplVar12 = (long **)param_1[5];
  lVar17 = *plVar11;
  if ((*(uint *)(param_2 + 4) >> 6 & 1) == 0) {
    sqlite3SelectPrep(plVar11,param_2,pplVar12);
    if ((int)plVar11[6] == 0) {
      uVar7 = 1;
      if (*(char *)(lVar17 + 99) != '\0') {
        uVar7 = 2;
      }
      return uVar7;
    }
  }
  else {
    lVar8 = *(long *)(param_2 + 0x50);
    iVar4 = 0;
    lVar14 = param_2;
    do {
      *(uint *)(lVar14 + 4) = *(uint *)(lVar14 + 4) | 4;
      local_a0 = 0;
      uStack_a8 = 0;
      local_b0 = (long **)0x0;
      uStack_b8 = 0;
      local_c0 = (int *)0x0;
      local_c8 = plVar11;
      local_98 = lVar14;
      iVar3 = sqlite3ResolveExprNames(&local_c8,*(undefined8 *)(lVar14 + 0x60));
      if (iVar3 != 0) {
        return 2;
      }
      piVar15 = *(int **)(lVar14 + 0x28);
      if ((*(byte *)(lVar14 + 6) & 1) != 0) {
        *(undefined8 *)(*(long *)(piVar15 + 0xc) + 0x48) = *(undefined8 *)(lVar14 + 0x48);
        *(undefined8 *)(lVar14 + 0x48) = 0;
      }
      if (0 < *piVar15) {
        lVar16 = 0;
        lVar18 = 0;
        do {
          lVar5 = *(long *)((long)piVar15 + lVar16 + 0x30);
          if ((lVar5 != 0) && ((*(byte *)(lVar5 + 4) >> 2 & 1) == 0)) {
            if (pplVar12 == (long **)0x0) {
              iVar3 = 0;
            }
            else {
              iVar3 = *(int *)(pplVar12 + 4);
            }
            lVar13 = plVar11[0x2a];
            lVar5 = *(long *)((long)piVar15 + lVar16 + 0x18);
            if (lVar5 != 0) {
              plVar11[0x2a] = lVar5;
            }
            local_80 = resolveSelectStep;
            uStack_78 = 0;
            pcStack_88 = resolveExprStep;
            local_90 = plVar11;
            local_68 = pplVar12;
            sqlite3WalkSelect(&local_90);
            plVar11[0x2a] = lVar13;
            if ((int)plVar11[6] != 0) {
              return 2;
            }
            if (*(char *)(lVar17 + 99) != '\0') {
              return 2;
            }
            if (pplVar12 != (long **)0x0) {
              uVar2 = 8;
              if (*(int *)(pplVar12 + 4) <= iVar3) {
                uVar2 = 0;
              }
              *(ushort *)((long)piVar15 + lVar16 + 0x45) =
                   *(ushort *)((long)piVar15 + lVar16 + 0x45) & 0xfff7 | uVar2;
            }
          }
          piVar15 = *(int **)(lVar14 + 0x28);
          lVar18 = lVar18 + 1;
          lVar16 = lVar16 + 0x70;
        } while (lVar18 < *piVar15);
      }
      local_a0._0_4_ = 0x4001;
      local_c0 = piVar15;
      local_b0 = pplVar12;
      iVar3 = sqlite3ResolveExprListNames(&local_c8,*(undefined8 *)(lVar14 + 0x20));
      uVar7 = local_a0._4_4_;
      if (iVar3 != 0) {
        return 2;
      }
      piVar15 = *(int **)(lVar14 + 0x38);
      if ((piVar15 == (int *)0x0) && (((uint)local_a0 >> 4 & 1) == 0)) {
        uVar1 = (uint)local_a0 & 0xffffbfee;
      }
      else {
        uVar1 = (uint)local_a0 & 0xffffbfff;
        *(uint *)(lVar14 + 4) = (uint)local_a0 & 0x8001000 | *(uint *)(lVar14 + 4) | 8;
      }
      uStack_b8 = *(undefined8 *)(lVar14 + 0x20);
      lVar18 = *(long *)(lVar14 + 0x40);
      local_a0 = CONCAT44(local_a0._4_4_,uVar1) | 0x80;
      if (lVar18 != 0) {
        if (piVar15 == (int *)0x0) {
          pcVar6 = "a GROUP BY clause is required before HAVING";
LAB_010af17c:
          sqlite3ErrorMsg(plVar11,pcVar6);
          return 2;
        }
        local_68 = &local_c8;
        local_a0 = CONCAT44(uVar7,uVar1) & 0xfffffffff7ff2fef | 0x80;
        local_90 = local_c8;
        pcStack_88 = resolveExprStep;
        local_80 = resolveSelectStep;
        if ((uVar1 & 0x80000) != 0) {
          local_80 = (code *)0x0;
        }
        uStack_78 = 0;
        iVar3 = *(int *)((long)local_c8 + 0x114) + *(int *)(lVar18 + 0x28);
        *(int *)((long)local_c8 + 0x114) = iVar3;
        if (*(int *)(*local_c8 + 0x94) < iVar3) {
          sqlite3ErrorMsg(local_c8,"Expression tree is too large (maximum depth %d)");
          return 2;
        }
        walkExpr(&local_90,lVar18);
        *(int *)((long)local_90 + 0x114) =
             *(int *)((long)local_90 + 0x114) - *(int *)(lVar18 + 0x28);
        *(uint *)(lVar18 + 4) = *(uint *)(lVar18 + 4) | (uint)local_a0 & 0x8010;
        local_a0 = CONCAT44(local_a0._4_4_,(uint)local_a0 | uVar1 & 0x8009010);
        if (0 < uStack_a8._4_4_) {
          return 2;
        }
        if (0 < (int)local_90[6]) {
          return 2;
        }
      }
      iVar3 = sqlite3ResolveExprNames(&local_c8,*(undefined8 *)(lVar14 + 0x30));
      if (iVar3 != 0) {
        return 2;
      }
      piVar9 = *(int **)(lVar14 + 0x28);
      iVar3 = *piVar9;
      if (0 < iVar3) {
        lVar16 = 0;
        lVar18 = 0;
        do {
          if ((*(ushort *)((long)piVar9 + lVar16 + 0x45) >> 2 & 1) != 0) {
            iVar3 = sqlite3ResolveExprListNames
                              (&local_c8,*(undefined8 *)((long)piVar9 + lVar16 + 0x68));
            if (iVar3 != 0) {
              return 2;
            }
            piVar9 = *(int **)(lVar14 + 0x28);
            iVar3 = *piVar9;
          }
          lVar18 = lVar18 + 1;
          lVar16 = lVar16 + 0x70;
        } while (lVar18 < iVar3);
      }
      if (1 < *(byte *)((long)plVar11 + 0x10c)) {
        for (lVar18 = *(long *)(lVar14 + 0x78); lVar18 != 0; lVar18 = *(long *)(lVar18 + 0x40)) {
          iVar3 = sqlite3ResolveExprListNames(&local_c8,*(undefined8 *)(lVar18 + 0x18));
          if (iVar3 != 0) {
            return 2;
          }
          iVar3 = sqlite3ResolveExprListNames(&local_c8,*(undefined8 *)(lVar18 + 0x10));
          if (iVar3 != 0) {
            return 2;
          }
        }
      }
      local_b0 = (long **)0x0;
      local_a0 = local_a0 | 0x4001;
      if ((*(byte *)(lVar14 + 6) & 1) != 0) {
        lVar18 = *(long *)(*(long *)(lVar14 + 0x28) + 0x30);
        *(undefined8 *)(lVar14 + 0x48) = *(undefined8 *)(lVar18 + 0x48);
        *(undefined8 *)(lVar18 + 0x48) = 0;
      }
      if (((*(long *)(lVar14 + 0x48) != 0) && (lVar8 == 0 || iVar4 != 0)) &&
         (iVar3 = resolveOrderGroupBy(&local_c8,lVar14,*(long *)(lVar14 + 0x48),"ORDER"), iVar3 != 0
         )) {
        return 2;
      }
      if (*(char *)(lVar17 + 99) != '\0') {
        return 2;
      }
      local_a0 = local_a0 & 0xffffffffffffbfff;
      if (piVar15 != (int *)0x0) {
        iVar3 = resolveOrderGroupBy(&local_c8,lVar14,piVar15,"GROUP");
        if (iVar3 != 0) {
          return 2;
        }
        if (*(char *)(lVar17 + 99) != '\0') {
          return 2;
        }
        iVar3 = *piVar15;
        if (0 < iVar3) {
          plVar10 = (long *)(piVar15 + 2);
          do {
            if ((*(byte *)(*plVar10 + 4) >> 4 & 1) != 0) {
              pcVar6 = "aggregate functions are not allowed in the GROUP BY clause";
              goto LAB_010af17c;
            }
            iVar3 = iVar3 + -1;
            plVar10 = plVar10 + 3;
          } while (iVar3 != 0);
        }
      }
      if ((*(long *)(lVar14 + 0x58) != 0) &&
         (**(int **)(lVar14 + 0x20) != **(int **)(*(long *)(lVar14 + 0x58) + 0x20))) {
        sqlite3SelectWrongNumTermsError(plVar11);
        return 2;
      }
      lVar14 = *(long *)(lVar14 + 0x50);
      iVar4 = iVar4 + 1;
    } while (lVar14 != 0);
    if ((lVar8 == 0) || (iVar4 = resolveCompoundOrderBy(plVar11,param_2), iVar4 == 0)) {
      return 1;
    }
  }
  return 2;
}

