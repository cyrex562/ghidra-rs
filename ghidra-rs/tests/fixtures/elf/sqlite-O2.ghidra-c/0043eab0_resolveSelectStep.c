
undefined8 resolveSelectStep(long *param_1,long param_2)

{
  byte *pbVar1;
  byte bVar2;
  char cVar3;
  long *plVar4;
  long lVar5;
  char *pcVar6;
  undefined1 auVar7 [16];
  bool bVar8;
  uint uVar9;
  int iVar10;
  undefined8 uVar11;
  long *plVar12;
  long lVar13;
  char *pcVar14;
  long lVar15;
  int iVar16;
  int *piVar17;
  int *piVar18;
  long lVar19;
  char *pcVar20;
  long lVar21;
  long *plVar22;
  long lVar23;
  long in_FS_OFFSET;
  int local_d4;
  int local_ac;
  long *local_a8;
  code *local_a0;
  code *pcStack_98;
  undefined8 local_90;
  long local_80;
  long *local_78;
  undefined1 local_70 [16];
  undefined1 local_60 [16];
  ulong local_50;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar9 = *(uint *)(param_2 + 4);
  if ((uVar9 & 4) == 0) {
    plVar4 = (long *)*param_1;
    lVar19 = param_1[5];
    lVar13 = *plVar4;
    if ((uVar9 & 0x40) != 0) {
      lVar15 = *(long *)(param_2 + 0x50);
      local_d4 = 0;
      lVar23 = param_2;
LAB_0043eb52:
      *(uint *)(lVar23 + 4) = uVar9 | 4;
      local_50 = 0;
      local_70 = (undefined1  [16])0x0;
      local_60 = (undefined1  [16])0x0;
      local_78 = plVar4;
      local_48 = lVar23;
      iVar10 = sqlite3ResolveExprNames(&local_78,*(undefined8 *)(lVar23 + 0x60));
      if (iVar10 != 0) goto LAB_0043eed0;
      piVar17 = *(int **)(lVar23 + 0x28);
      if ((*(byte *)(lVar23 + 6) & 1) != 0) {
        *(undefined8 *)(*(long *)(piVar17 + 0xc) + 0x48) = *(undefined8 *)(lVar23 + 0x48);
        *(undefined8 *)(lVar23 + 0x48) = 0;
      }
      if (0 < *piVar17) {
        iVar10 = 0;
        do {
          lVar21 = (long)iVar10;
          if ((*(long *)(piVar17 + lVar21 * 0x1c + 0xc) != 0) &&
             ((*(byte *)(*(long *)(piVar17 + lVar21 * 0x1c + 0xc) + 4) & 4) == 0)) {
            iVar16 = 0;
            if (lVar19 != 0) {
              iVar16 = *(int *)(lVar19 + 0x20);
            }
            lVar5 = plVar4[0x2a];
            if (*(long *)(piVar17 + lVar21 * 0x1c + 6) != 0) {
              plVar4[0x2a] = *(long *)(piVar17 + lVar21 * 0x1c + 6);
            }
            local_90 = 0;
            local_a0 = resolveExprStep;
            pcStack_98 = resolveSelectStep;
            local_a8 = plVar4;
            local_80 = lVar19;
            sqlite3WalkSelect(&local_a8);
            plVar4[0x2a] = lVar5;
            if (((int)plVar4[6] != 0) || (*(char *)(lVar13 + 99) != '\0')) goto LAB_0043eed0;
            if (lVar19 != 0) {
              *(byte *)((long)piVar17 + lVar21 * 0x70 + 0x45) =
                   *(byte *)((long)piVar17 + lVar21 * 0x70 + 0x45) & 0xf7 |
                   (iVar16 < *(int *)(lVar19 + 0x20)) << 3;
            }
            piVar17 = *(int **)(lVar23 + 0x28);
          }
          iVar10 = iVar10 + 1;
        } while (iVar10 < *piVar17);
      }
      local_50 = CONCAT44(local_50._4_4_,0x4001);
      local_70._0_8_ = piVar17;
      local_60._0_8_ = lVar19;
      iVar10 = sqlite3ResolveExprListNames(&local_78,*(undefined8 *)(lVar23 + 0x20));
      if (iVar10 != 0) goto LAB_0043eed0;
      piVar17 = *(int **)(lVar23 + 0x38);
      uVar11 = *(undefined8 *)(lVar23 + 0x20);
      if (piVar17 == (int *)0x0) {
        if ((local_50 & 0x10) == 0) {
          local_50 = local_50 & 0xffffffffffffbffe;
        }
        else {
          *(uint *)(lVar23 + 4) = (uint)local_50 & 0x8001000 | *(uint *)(lVar23 + 4) | 8;
          local_50 = local_50 & 0xffffffffffffbfff;
        }
        local_50 = local_50 | 0x80;
        local_70._8_8_ = uVar11;
        if (*(long *)(lVar23 + 0x40) != 0) {
          sqlite3ErrorMsg(plVar4,"a GROUP BY clause is required before HAVING");
          goto LAB_0043eed0;
        }
      }
      else {
        *(uint *)(lVar23 + 4) = (uint)local_50 & 0x8001000 | *(uint *)(lVar23 + 4) | 8;
        local_70._8_8_ = uVar11;
        local_50 = local_50 & 0xffffffffffffbfff | 0x80;
        if ((*(long *)(lVar23 + 0x40) != 0) &&
           (iVar10 = sqlite3ResolveExprNames(&local_78), iVar10 != 0)) goto LAB_0043eed0;
      }
      iVar10 = sqlite3ResolveExprNames(&local_78,*(undefined8 *)(lVar23 + 0x30));
      if (iVar10 != 0) goto LAB_0043eed0;
      piVar18 = *(int **)(lVar23 + 0x28);
      iVar10 = 0;
      if (0 < *piVar18) {
        do {
          while ((*(byte *)((long)piVar18 + (long)iVar10 * 0x70 + 0x45) & 4) == 0) {
            iVar10 = iVar10 + 1;
            if (*piVar18 <= iVar10) goto LAB_0043edba;
          }
          iVar16 = sqlite3ResolveExprListNames
                             (&local_78,*(undefined8 *)(piVar18 + (long)iVar10 * 0x1c + 0x1a));
          if (iVar16 != 0) goto LAB_0043eed0;
          piVar18 = *(int **)(lVar23 + 0x28);
          iVar10 = iVar10 + 1;
        } while (iVar10 < *piVar18);
      }
LAB_0043edba:
      if (1 < *(byte *)((long)plVar4 + 0x10c)) {
        for (lVar21 = *(long *)(lVar23 + 0x78); lVar21 != 0; lVar21 = *(long *)(lVar21 + 0x40)) {
          iVar10 = sqlite3ResolveExprListNames(&local_78,*(undefined8 *)(lVar21 + 0x18));
          if ((iVar10 != 0) ||
             (iVar10 = sqlite3ResolveExprListNames(&local_78,*(undefined8 *)(lVar21 + 0x10)),
             iVar10 != 0)) goto LAB_0043eed0;
        }
      }
      local_50 = local_50 | 0x4001;
      auVar7._8_8_ = 0;
      auVar7._0_8_ = local_60._8_8_;
      local_60 = auVar7 << 0x40;
      if ((*(byte *)(lVar23 + 6) & 1) != 0) {
        lVar21 = *(long *)(*(long *)(lVar23 + 0x28) + 0x30);
        *(undefined8 *)(lVar23 + 0x48) = *(undefined8 *)(lVar21 + 0x48);
        *(undefined8 *)(lVar21 + 0x48) = 0;
      }
      if (((((int)(uint)(lVar15 != 0) <= local_d4) && (*(long *)(lVar23 + 0x48) != 0)) &&
          (iVar10 = resolveOrderGroupBy(&local_78,lVar23,*(long *)(lVar23 + 0x48),"ORDER"),
          iVar10 != 0)) || (*(char *)(lVar13 + 99) != '\0')) goto LAB_0043eed0;
      local_50 = local_50 & 0xffffffffffffbfff;
      if (piVar17 != (int *)0x0) {
        iVar10 = resolveOrderGroupBy(&local_78,lVar23,piVar17,"GROUP");
        if ((iVar10 != 0) || (*(char *)(lVar13 + 99) != '\0')) goto LAB_0043eed0;
        if (0 < *piVar17) {
          plVar12 = (long *)(piVar17 + 2);
          do {
            if ((*(byte *)(*plVar12 + 4) & 0x10) != 0) {
              sqlite3ErrorMsg(plVar4,"aggregate functions are not allowed in the GROUP BY clause");
              goto LAB_0043eed0;
            }
            plVar12 = plVar12 + 3;
          } while (plVar12 != (long *)(piVar17 + (long)*piVar17 * 6 + 2));
        }
      }
      pcVar20 = *(char **)(lVar23 + 0x58);
      if ((pcVar20 != (char *)0x0) && (**(int **)(lVar23 + 0x20) != **(int **)(pcVar20 + 0x20))) {
        if ((pcVar20[5] & 2U) == 0) {
          cVar3 = *pcVar20;
          if (cVar3 == -0x79) {
            pcVar20 = "EXCEPT";
          }
          else {
            pcVar20 = "INTERSECT";
            if (cVar3 != -0x78) {
              if (cVar3 == -0x7a) {
                pcVar20 = "UNION ALL";
              }
              else {
                pcVar20 = "UNION";
              }
            }
          }
          sqlite3ErrorMsg(plVar4,
                          "SELECTs to the left and right of %s do not have the same number of result columns"
                          ,pcVar20);
        }
        else {
          sqlite3ErrorMsg(plVar4,"all VALUES must have the same number of terms");
        }
        goto LAB_0043eed0;
      }
      lVar23 = *(long *)(lVar23 + 0x50);
      if (lVar23 != 0) goto code_r0x0043ee75;
      if ((lVar15 == 0) || (piVar17 = *(int **)(param_2 + 0x48), piVar17 == (int *)0x0))
      goto LAB_0043ef40;
      lVar19 = *plVar4;
      iVar10 = *piVar17;
      if (*(int *)(lVar19 + 0x90) < iVar10) {
        sqlite3ErrorMsg(plVar4,"too many terms in ORDER BY clause");
        goto LAB_0043eed0;
      }
      iVar16 = 0;
      if (0 < iVar10) {
        do {
          lVar13 = (long)iVar16;
          iVar16 = iVar16 + 1;
          pbVar1 = (byte *)((long)piVar17 + lVar13 * 0x18 + 0x19);
          *pbVar1 = *pbVar1 & 0xfb;
        } while (iVar10 != iVar16);
      }
      *(undefined8 *)(param_2 + 0x58) = 0;
      lVar13 = *(long *)(param_2 + 0x50);
      while (lVar15 = lVar13, lVar15 != 0) {
        *(long *)(lVar15 + 0x58) = param_2;
        param_2 = lVar15;
        lVar13 = *(long *)(lVar15 + 0x50);
      }
LAB_0043f0c0:
      if (0 < iVar10) {
        bVar8 = false;
        piVar18 = *(int **)(param_2 + 0x20);
        plVar12 = (long *)(piVar17 + 2);
        iVar16 = 0;
LAB_0043f0f0:
        local_ac = -1;
        if ((*(byte *)((long)plVar12 + 0x11) & 4) == 0) {
          pcVar20 = (char *)*plVar12;
          while (pcVar20 != (char *)0x0) {
            if ((*(uint *)(pcVar20 + 4) & 0x41000) == 0) {
              iVar10 = sqlite3ExprIsInteger(pcVar20,&local_ac);
              if (iVar10 == 0) {
                if ((*pcVar20 != ';') || (*piVar18 < 1)) goto LAB_0043f229;
                lVar13 = *(long *)(pcVar20 + 8);
                plVar22 = (long *)(piVar18 + 4);
                iVar10 = 0;
                goto LAB_0043f310;
              }
              if ((0 < local_ac) && (iVar10 = local_ac, local_ac <= *piVar18)) goto LAB_0043f165;
              sqlite3ErrorMsg(plVar4,"%r %s BY term out of range - should be between 1 and %d",
                              iVar16 + 1,"ORDER",*piVar18);
              goto LAB_0043eed0;
            }
            if ((*(uint *)(pcVar20 + 4) & 0x40000) == 0) {
              pcVar20 = *(char **)(pcVar20 + 0x10);
            }
            else {
              pcVar20 = *(char **)(*(long *)(pcVar20 + 0x20) + 8);
            }
          }
        }
        goto LAB_0043f190;
      }
      goto LAB_0043ef40;
    }
    sqlite3SelectPrep(plVar4,param_2,lVar19);
    if (((int)plVar4[6] != 0) || (*(char *)(lVar13 + 99) != '\0')) {
LAB_0043eed0:
      uVar11 = 2;
      goto LAB_0043eed5;
    }
  }
  goto LAB_0043ef40;
code_r0x0043ee75:
  local_d4 = local_d4 + 1;
  uVar9 = *(uint *)(lVar23 + 4);
  goto LAB_0043eb52;
LAB_0043f310:
  do {
    if ((*(byte *)((long)piVar18 + (long)iVar10 * 0x18 + 0x19) & 3) == 0) {
      if (*plVar22 == 0) {
        if (lVar13 == 0) {
LAB_0043f360:
          iVar10 = iVar10 + 1;
          goto LAB_0043f165;
        }
      }
      else if (lVar13 != 0) {
        lVar15 = 0;
        do {
          bVar2 = *(byte *)(*plVar22 + lVar15);
          if (bVar2 == *(byte *)(lVar13 + lVar15)) {
            if (bVar2 == 0) goto LAB_0043f360;
          }
          else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*(byte *)(lVar13 + lVar15)])
          break;
          lVar15 = lVar15 + 1;
        } while( true );
      }
    }
    iVar10 = iVar10 + 1;
    plVar22 = plVar22 + 3;
  } while (iVar10 != *piVar18);
LAB_0043f229:
  lVar13 = exprDup(lVar19,pcVar20,0,0);
  if (*(char *)(lVar19 + 99) == '\0') {
    iVar10 = resolveOrderByTermToExprList(plVar4,param_2,lVar13);
    if ((*(byte *)((long)plVar4 + 0x10c) < 2) || (iVar10 == 0)) {
      if (lVar13 != 0) {
        sqlite3ExprDeleteNN(lVar19,lVar13);
      }
      if (iVar10 == 0) goto LAB_0043f25b;
    }
    else {
      resolveOrderByTermToExprList(plVar4,param_2,pcVar20);
      if (lVar13 != 0) {
        sqlite3ExprDeleteNN(lVar19,lVar13);
      }
    }
LAB_0043f165:
    if (*(byte *)((long)plVar4 + 0x10c) < 2) {
      local_a8 = (long *)0x0;
      local_a0 = (code *)((ulong)local_a0 & 0xffffffff00000000);
      lVar13 = sqlite3ExprAlloc(lVar19,0x9a,&local_a8,0);
      if (lVar13 == 0) goto LAB_0043eed0;
      *(uint *)(lVar13 + 4) = *(uint *)(lVar13 + 4) | 0x400;
      *(int *)(lVar13 + 8) = iVar10;
      pcVar6 = (char *)*plVar12;
      if ((char *)*plVar12 == pcVar20) {
        *plVar12 = lVar13;
      }
      else {
        do {
          pcVar14 = pcVar6;
          pcVar6 = *(char **)(pcVar14 + 0x10);
        } while (*pcVar6 == 'p');
        *(long *)(pcVar14 + 0x10) = lVar13;
      }
      sqlite3ExprDeleteNN(lVar19,pcVar20);
      *(short *)((long)plVar12 + 0x14) = (short)iVar10;
    }
    *(byte *)((long)plVar12 + 0x11) = *(byte *)((long)plVar12 + 0x11) | 4;
    iVar10 = *piVar17;
  }
  else {
    if (lVar13 != 0) {
      sqlite3ExprDeleteNN(lVar19,lVar13);
    }
LAB_0043f25b:
    bVar8 = true;
    iVar10 = *piVar17;
  }
LAB_0043f190:
  iVar16 = iVar16 + 1;
  plVar12 = plVar12 + 3;
  if (iVar10 <= iVar16) goto code_r0x0043f1a1;
  goto LAB_0043f0f0;
code_r0x0043f1a1:
  param_2 = *(long *)(param_2 + 0x58);
  if ((param_2 == 0) || (!bVar8)) goto LAB_0043f1bb;
  goto LAB_0043f0c0;
LAB_0043f1bb:
  iVar16 = 0;
  if (0 < iVar10) {
    do {
      lVar19 = (long)iVar16;
      iVar16 = iVar16 + 1;
      if ((*(byte *)((long)piVar17 + lVar19 * 0x18 + 0x19) & 4) == 0) {
        sqlite3ErrorMsg(plVar4,"%r ORDER BY term does not match any column in the result set",iVar16
                       );
        goto LAB_0043eed0;
      }
    } while (iVar10 != iVar16);
  }
LAB_0043ef40:
  uVar11 = 1;
LAB_0043eed5:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar11;
}

