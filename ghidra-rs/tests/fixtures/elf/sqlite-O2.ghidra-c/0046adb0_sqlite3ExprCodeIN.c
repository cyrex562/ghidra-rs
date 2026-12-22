
void sqlite3ExprCodeIN(long *param_1,long param_2,uint param_3,uint param_4)

{
  undefined1 uVar1;
  char cVar2;
  char *pcVar3;
  long *plVar4;
  undefined4 uVar5;
  char cVar6;
  byte bVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  char *pcVar14;
  int *piVar15;
  long lVar16;
  undefined8 uVar17;
  uint uVar18;
  int *piVar19;
  undefined1 *puVar20;
  int *piVar21;
  long lVar22;
  char *pcVar23;
  uint uVar24;
  ulong uVar25;
  long in_FS_OFFSET;
  bool bVar26;
  int local_98;
  int local_78;
  uint local_74;
  int local_50;
  undefined1 local_4c [4];
  undefined4 local_48;
  int local_44;
  long local_40;
  
  uVar1 = *(undefined1 *)((long)param_1 + 0x23);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  pcVar3 = *(char **)(param_2 + 0x10);
  local_50 = 0;
  iVar8 = sqlite3ExprCheckIN();
  if (iVar8 == 0) {
    pcVar14 = (char *)exprINAffinity_isra_0(*param_1,param_2);
    pcVar23 = *(char **)(param_2 + 0x10);
    cVar6 = *pcVar23;
    if (cVar6 == -0x51) {
      cVar6 = pcVar23[2];
    }
    if (cVar6 == -0x50) {
      uVar25 = (ulong)**(int **)(pcVar23 + 0x20);
      lVar22 = uVar25 * 5 + 1;
    }
    else {
      lVar22 = 6;
      uVar25 = 1;
      if (cVar6 == -0x77) {
        uVar25 = (ulong)**(int **)(*(long *)(pcVar23 + 0x20) + 0x20);
        lVar22 = uVar25 * 5 + 1;
      }
    }
    piVar15 = (int *)sqlite3DbMallocZero(*param_1,lVar22);
    lVar22 = *param_1;
    if (*(char *)(lVar22 + 99) == '\0') {
      piVar19 = &local_50;
      if (param_3 == param_4) {
        piVar19 = (int *)0x0;
      }
      plVar4 = (long *)param_1[2];
      iVar8 = sqlite3FindInIndex(param_1,param_2,3,piVar19,piVar15,&local_48);
      *(undefined1 *)((long)param_1 + 0x23) = 0;
      local_78 = exprCodeVector(param_1,pcVar3,local_4c);
      *(undefined1 *)((long)param_1 + 0x23) = uVar1;
      iVar11 = (int)uVar25;
      local_98 = local_78;
      if (0 < iVar11) {
        iVar9 = 0;
        piVar19 = piVar15;
LAB_0046af10:
        uVar18 = param_3;
        if (*piVar19 == iVar9) goto LAB_0046af00;
        if (iVar11 != iVar9) {
          piVar19 = piVar15;
          local_98 = sqlite3GetTempRange(param_1,uVar25 & 0xffffffff);
          iVar9 = local_78;
          do {
            iVar10 = *piVar19;
            piVar19 = piVar19 + 1;
            sqlite3VdbeAddOp3(plVar4,0x4e,iVar9,iVar10 + local_98,0);
            iVar9 = iVar9 + 1;
          } while (piVar15 + iVar11 != piVar19);
          if (iVar8 == 5) goto LAB_0046b918;
          if (param_3 != param_4) goto LAB_0046afab;
          if ((int)param_1[6] != 0) goto LAB_0046b098;
          uVar24 = 0;
          goto LAB_0046afd0;
        }
        goto LAB_0046b1a0;
      }
      if (iVar11 == 0) {
        if (iVar8 == 5) goto LAB_0046b696;
        if (param_3 != param_4) {
          uVar24 = *(int *)((long)param_1 + 0x44) - 1;
          *(uint *)((long)param_1 + 0x44) = uVar24;
          if ((int)param_1[6] != 0) goto LAB_0046b098;
          goto LAB_0046b209;
        }
        if ((int)param_1[6] != 0) goto LAB_0046b549;
        if (iVar8 != 1) {
          sqlite3VdbeAddOp4(plVar4,0x5e,local_78,0,0,pcVar14,0);
          bVar26 = false;
          goto LAB_0046b9a5;
        }
        bVar26 = false;
        uVar24 = 0;
        uVar5 = local_48;
LAB_0046b5e0:
        sqlite3VdbeAddOp3(plVar4,0x20,uVar5,param_3,local_98);
        iVar8 = (int)plVar4[0x13];
        if (iVar8 < *(int *)((long)plVar4 + 0x9c)) {
          *(int *)(plVar4 + 0x13) = iVar8 + 1;
          lVar16 = (long)iVar8;
          lVar22 = plVar4[0x12];
          *(undefined8 *)(lVar22 + lVar16 * 0x18) = 0xb;
          *(undefined8 *)(lVar22 + 8 + lVar16 * 0x18) = 0;
          *(undefined8 *)(lVar22 + 0x10 + lVar16 * 0x18) = 0;
        }
        else {
          iVar8 = growOp3(plVar4,0xb,0,0,0);
        }
        if ((iVar11 == 1) && (local_50 != 0)) {
LAB_0046b29b:
          sqlite3VdbeAddOp3(plVar4,0x33,local_50,param_3,0);
        }
        if (param_3 == param_4) {
          sqlite3VdbeGoto_isra_0(plVar4);
        }
      }
      else {
        local_98 = sqlite3GetTempRange(param_1,uVar25 & 0xffffffff);
        if (iVar8 == 5) {
LAB_0046b918:
          bVar26 = local_78 != local_98;
          local_78 = local_98;
          bVar26 = bVar26 && local_98 != 0;
          goto LAB_0046b69b;
        }
        if (param_3 == param_4) {
          uVar24 = 0;
          if ((int)param_1[6] != 0) goto LAB_0046b098;
        }
        else {
LAB_0046afab:
          uVar24 = *(int *)((long)param_1 + 0x44) - 1;
          *(uint *)((long)param_1 + 0x44) = uVar24;
          if ((int)param_1[6] != 0) {
LAB_0046b098:
            bVar26 = local_78 != local_98 && local_98 != 0;
            goto LAB_0046b0ae;
          }
          uVar18 = uVar24;
          if (0 < iVar11) goto LAB_0046afd0;
        }
LAB_0046b209:
        bVar26 = local_98 != 0 && local_78 != local_98;
        uVar5 = local_48;
        if (iVar8 == 1) goto LAB_0046b5e0;
        sqlite3VdbeAddOp4(plVar4,0x5e,local_98,uVar25 & 0xffffffff,0,pcVar14,uVar25);
        if (param_3 == param_4) {
LAB_0046b9a5:
          sqlite3VdbeAddOp4Int(plVar4,0x1e,local_48,param_3,local_98,uVar25 & 0xffffffff);
          goto LAB_0046b0ae;
        }
        iVar8 = sqlite3VdbeAddOp4Int(plVar4,0x1f,local_48,0,local_98,uVar25 & 0xffffffff);
        if ((local_50 != 0) && (iVar11 == 1)) goto LAB_0046b29b;
      }
      iVar9 = 0;
      if (uVar24 != 0) {
        lVar22 = plVar4[3];
        if (*(int *)(lVar22 + 0x44) + *(int *)(lVar22 + 0x48) < 0) {
          resizeResolveLabel(lVar22,plVar4);
        }
        else {
          *(int *)(*(long *)(lVar22 + 0x50) + (long)(int)~uVar24 * 4) = (int)plVar4[0x13];
        }
      }
      iVar10 = (int)plVar4[0x13];
      if (iVar10 < *(int *)((long)plVar4 + 0x9c)) {
        *(int *)(plVar4 + 0x13) = iVar10 + 1;
        lVar16 = (long)iVar10;
        lVar22 = plVar4[0x12];
        *(undefined4 *)(lVar22 + 4 + lVar16 * 0x18) = uVar5;
        *(undefined4 *)(lVar22 + 0xc + lVar16 * 0x18) = 0;
        *(uint *)(lVar22 + 8 + lVar16 * 0x18) = param_3;
        *(undefined8 *)(lVar22 + 0x10 + lVar16 * 0x18) = 0;
        *(undefined4 *)(lVar22 + lVar16 * 0x18) = 0x26;
      }
      else {
        iVar10 = growOp3(plVar4,0x26,uVar5,param_3,0);
      }
      if (iVar11 < 2) {
        if (iVar11 == 1) {
          local_74 = param_3;
          goto LAB_0046b415;
        }
        sqlite3VdbeAddOp3(plVar4,0xb,0,param_4,0);
      }
      else {
        local_74 = *(int *)((long)param_1 + 0x44) - 1;
        *(uint *)((long)param_1 + 0x44) = local_74;
LAB_0046b415:
        do {
          if (*(char *)((long)param_1 + 0x1f) == '\0') {
            iVar12 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar12;
          }
          else {
            bVar7 = *(char *)((long)param_1 + 0x1f) - 1;
            *(byte *)((long)param_1 + 0x1f) = bVar7;
            iVar12 = *(int *)((long)param_1 + (ulong)bVar7 * 4 + 200);
          }
          cVar6 = *pcVar3;
          cVar2 = cVar6;
          if (cVar6 == -0x51) {
            cVar2 = pcVar3[2];
          }
          pcVar23 = pcVar3;
          if (cVar2 == -0x50) {
            iVar13 = **(int **)(pcVar3 + 0x20);
LAB_0046b45a:
            if (1 < iVar13) {
              if ((pcVar3[2] == -0x77) || (cVar6 == -0x77)) {
                pcVar23 = *(char **)(*(long *)(*(long *)(pcVar3 + 0x20) + 0x20) + (long)iVar9 * 0x18
                                    + 8);
              }
              else {
                pcVar23 = *(char **)(*(long *)(pcVar3 + 0x20) + 8 + (long)iVar9 * 0x18);
              }
            }
          }
          else if (cVar2 == -0x77) {
            iVar13 = **(int **)(*(long *)(pcVar3 + 0x20) + 0x20);
            goto LAB_0046b45a;
          }
          uVar17 = sqlite3ExprCollSeq(param_1,pcVar23);
          sqlite3VdbeAddOp3(plVar4,0x5c,uVar5,iVar9,iVar12);
          sqlite3VdbeAddOp4(plVar4,0x34,local_98 + iVar9,local_74,iVar12,uVar17,0xfffffffffffffffe);
          if (iVar12 != 0) {
            bVar7 = *(byte *)((long)param_1 + 0x1f);
            if (bVar7 < 8) {
              *(byte *)((long)param_1 + 0x1f) = bVar7 + 1;
              *(int *)((long)param_1 + (ulong)bVar7 * 4 + 200) = iVar12;
            }
          }
          iVar9 = iVar9 + 1;
        } while (iVar9 < iVar11);
        sqlite3VdbeAddOp3(plVar4,0xb,0,param_4,0);
        if (iVar11 != 1) {
          lVar22 = plVar4[3];
          if (*(int *)(lVar22 + 0x44) + *(int *)(lVar22 + 0x48) < 0) {
            resizeResolveLabel(lVar22,plVar4);
          }
          else {
            *(int *)(*(long *)(lVar22 + 0x50) + (long)(int)~local_74 * 4) = (int)plVar4[0x13];
          }
          sqlite3VdbeAddOp3(plVar4,5,uVar5,iVar10 + 1,0);
          sqlite3VdbeAddOp3(plVar4,0xb,0,param_3,0);
        }
      }
      if (iVar8 < 0) {
        iVar8 = (int)plVar4[0x13] + -1;
      }
      puVar20 = &dummy_68;
      if (*(char *)(*plVar4 + 99) == '\0') {
        puVar20 = (undefined1 *)(plVar4[0x12] + (long)iVar8 * 0x18);
      }
      *(int *)(puVar20 + 8) = (int)plVar4[0x13];
      goto LAB_0046b0ae;
    }
    goto LAB_0046b0e0;
  }
  goto LAB_0046adfb;
LAB_0046af00:
  iVar9 = iVar9 + 1;
  piVar19 = piVar19 + 1;
  if (iVar9 == iVar11) goto LAB_0046b1a0;
  goto LAB_0046af10;
LAB_0046b1a0:
  if (iVar8 != 5) {
    if (param_3 == param_4) {
      uVar24 = 0;
      if ((int)param_1[6] != 0) {
LAB_0046b549:
        lVar22 = *param_1;
        goto LAB_0046b0e0;
      }
    }
    else {
      uVar24 = *(int *)((long)param_1 + 0x44) - 1;
      *(uint *)((long)param_1 + 0x44) = uVar24;
      if ((int)param_1[6] != 0) goto LAB_0046b098;
      uVar18 = uVar24;
    }
LAB_0046afd0:
    iVar9 = 0;
    do {
      pcVar23 = *(char **)(param_2 + 0x10);
      cVar6 = *pcVar23;
      cVar2 = cVar6;
      if (cVar6 == -0x51) {
        cVar2 = pcVar23[2];
      }
      if (cVar2 == -0x50) {
        iVar10 = **(int **)(pcVar23 + 0x20);
LAB_0046b142:
        if (1 < iVar10) {
          if ((pcVar23[2] == -0x77) || (cVar6 == -0x77)) {
            pcVar23 = *(char **)(*(long *)(*(long *)(pcVar23 + 0x20) + 0x20) + (long)iVar9 * 0x18 +
                                8);
          }
          else {
            pcVar23 = *(char **)(*(long *)(pcVar23 + 0x20) + 8 + (long)iVar9 * 0x18);
          }
        }
      }
      else if (cVar2 == -0x77) {
        iVar10 = **(int **)(*(long *)(pcVar23 + 0x20) + 0x20);
        goto LAB_0046b142;
      }
      lVar22 = *param_1;
      if (*(char *)(lVar22 + 99) != '\0') goto LAB_0046b0e0;
      iVar10 = sqlite3ExprCanBeNull(pcVar23);
      if (iVar10 != 0) {
        sqlite3VdbeAddOp3(plVar4,0x32,local_98 + iVar9,uVar18,0);
      }
      iVar9 = iVar9 + 1;
    } while (iVar9 != iVar11);
    goto LAB_0046b209;
  }
LAB_0046b696:
  bVar26 = false;
LAB_0046b69b:
  iVar9 = 0;
  iVar8 = *(int *)((long)param_1 + 0x44);
  uVar17 = *(undefined8 *)(param_2 + 0x10);
  piVar19 = *(int **)(param_2 + 0x20);
  iVar11 = iVar8 + -1;
  *(int *)((long)param_1 + 0x44) = iVar11;
  uVar17 = sqlite3ExprCollSeq(param_1,uVar17);
  if (param_3 == param_4) {
    iVar10 = 0;
    if (0 < *piVar19) goto LAB_0046b712;
  }
  else {
    if (*(char *)((long)param_1 + 0x1f) == '\0') {
      iVar10 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar10;
    }
    else {
      bVar7 = *(char *)((long)param_1 + 0x1f) - 1;
      *(byte *)((long)param_1 + 0x1f) = bVar7;
      iVar10 = *(int *)((long)param_1 + (ulong)bVar7 * 4 + 200);
    }
    sqlite3VdbeAddOp3(plVar4,0x66,local_78,local_78,iVar10);
    if (0 < *piVar19) {
LAB_0046b712:
      piVar21 = piVar19 + 2;
      do {
        iVar12 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)piVar21,&local_44);
        if ((iVar10 != 0) && (iVar13 = sqlite3ExprCanBeNull(*(undefined8 *)piVar21), iVar13 != 0)) {
          sqlite3VdbeAddOp3(plVar4,0x66,iVar10,iVar12,iVar10);
        }
        if (local_44 != 0) {
          bVar7 = *(byte *)((long)param_1 + 0x1f);
          if (bVar7 < 8) {
            *(byte *)((long)param_1 + 0x1f) = bVar7 + 1;
            *(int *)((long)param_1 + (ulong)bVar7 * 4 + 200) = local_44;
          }
        }
        if ((iVar9 < *piVar19 + -1) || (param_3 != param_4)) {
          sqlite3VdbeAddOp4(plVar4,(iVar12 != local_78) * '\x02' + '3',local_78,iVar11,iVar12,uVar17
                            ,0xfffffffffffffffe);
          if (0 < (int)plVar4[0x13]) {
            *(short *)(plVar4[0x12] + ((long)(int)plVar4[0x13] * 3 + -3) * 8 + 2) = (short)*pcVar14;
          }
        }
        else {
          sqlite3VdbeAddOp4(plVar4,(iVar12 != local_78) * '\x02' + '2',local_78,param_3,iVar12,
                            uVar17,0xfffffffffffffffe);
          if (0 < (int)plVar4[0x13]) {
            *(ushort *)(plVar4[0x12] + ((long)(int)plVar4[0x13] * 3 + -3) * 8 + 2) =
                 (short)*pcVar14 | 0x10;
          }
        }
        iVar9 = iVar9 + 1;
        piVar21 = piVar21 + 6;
      } while (iVar9 < *piVar19);
    }
    if (iVar10 != 0) {
      sqlite3VdbeAddOp3(plVar4,0x32,iVar10,param_4,0);
      sqlite3VdbeGoto_isra_0(plVar4,param_3);
    }
  }
  lVar22 = plVar4[3];
  if (*(int *)(lVar22 + 0x44) + *(int *)(lVar22 + 0x48) < 0) {
    resizeResolveLabel(lVar22,plVar4);
  }
  else {
    *(int *)(*(long *)(lVar22 + 0x50) + (long)-iVar8 * 4) = (int)plVar4[0x13];
  }
  if (iVar10 != 0) {
    bVar7 = *(byte *)((long)param_1 + 0x1f);
    if (bVar7 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar7 + 1;
      *(int *)((long)param_1 + (ulong)bVar7 * 4 + 200) = iVar10;
    }
  }
  local_98 = local_78;
LAB_0046b0ae:
  lVar22 = *param_1;
  if (bVar26) {
    bVar7 = *(byte *)((long)param_1 + 0x1f);
    if (bVar7 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar7 + 1;
      *(int *)((long)param_1 + (ulong)bVar7 * 4 + 200) = local_98;
    }
  }
LAB_0046b0e0:
  if (piVar15 != (int *)0x0) {
    sqlite3DbFreeNN(lVar22,piVar15);
    lVar22 = *param_1;
  }
  if (pcVar14 != (char *)0x0) {
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3DbFreeNN(lVar22,pcVar14);
      return;
    }
    goto LAB_0046ba91;
  }
LAB_0046adfb:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_0046ba91:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

