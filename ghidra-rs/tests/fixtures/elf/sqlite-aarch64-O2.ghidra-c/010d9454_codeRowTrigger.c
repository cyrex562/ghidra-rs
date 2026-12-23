
undefined8 * codeRowTrigger(long *param_1,long *param_2,long param_3,uint param_4)

{
  long *plVar1;
  undefined1 uVar2;
  char cVar3;
  int iVar4;
  undefined8 *puVar5;
  long *plVar6;
  long *plVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  long lVar12;
  uint uVar13;
  long lVar14;
  long lVar15;
  undefined1 *puVar16;
  undefined8 *puVar17;
  long lVar18;
  long *plVar19;
  char *pcVar20;
  uint local_10c;
  long *local_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  undefined1 local_90 [24];
  undefined8 local_78;
  
  lVar18 = *param_1;
  plVar1 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar1 = (long *)param_1[0x14];
  }
  if (lVar18 == 0) {
    puVar5 = (undefined8 *)sqlite3Malloc(0x28);
    if (puVar5 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    puVar5[4] = 0;
    puVar5[1] = 0;
    *puVar5 = 0;
    puVar5[3] = 0;
    puVar5[2] = 0;
    lVar14 = plVar1[0x2e];
    plVar1[0x2e] = (long)puVar5;
    puVar5[1] = lVar14;
    plVar6 = (long *)sqlite3Malloc(0x30);
  }
  else {
    puVar5 = (undefined8 *)sqlite3DbMallocRawNN(lVar18,0x28);
    if (puVar5 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    puVar5[4] = 0;
    puVar5[1] = 0;
    *puVar5 = 0;
    puVar5[3] = 0;
    puVar5[2] = 0;
    lVar14 = plVar1[0x2e];
    plVar1[0x2e] = (long)puVar5;
    puVar5[1] = lVar14;
    plVar6 = (long *)sqlite3DbMallocRawNN(lVar18,0x30);
  }
  if (plVar6 == (long *)0x0) {
    puVar5[2] = 0;
    return (undefined8 *)0x0;
  }
  plVar6[3] = 0;
  plVar6[2] = 0;
  plVar6[5] = 0;
  plVar6[4] = 0;
  plVar6[1] = 0;
  *plVar6 = 0;
  lVar14 = plVar1[2];
  puVar5[2] = plVar6;
  *puVar5 = param_2;
  lVar15 = *(long *)(lVar14 + 0x120);
  *(uint *)(puVar5 + 3) = param_4;
  *(long **)(lVar14 + 0x120) = plVar6;
  plVar6[5] = lVar15;
  *(undefined8 *)((long)puVar5 + 0x1c) = 0xffffffffffffffff;
  if (lVar18 == 0) {
    plVar7 = (long *)sqlite3Malloc(400);
joined_r0x010d9580:
    if (plVar7 == (long *)0x0) {
      return (undefined8 *)0x0;
    }
  }
  else {
    if (*(ushort *)(lVar18 + 0x19c) < 400) {
      if (*(int *)(lVar18 + 0x198) == 0) {
        *(int *)(lVar18 + 0x1ac) = *(int *)(lVar18 + 0x1ac) + 1;
      }
      else if (*(char *)(lVar18 + 99) != '\0') {
        return (undefined8 *)0x0;
      }
LAB_010d95b0:
      plVar7 = (long *)dbMallocRawFinish(lVar18,400);
      goto joined_r0x010d9580;
    }
    plVar7 = *(long **)(lVar18 + 0x1c0);
    if (plVar7 == (long *)0x0) {
      plVar7 = *(long **)(lVar18 + 0x1b8);
      if (plVar7 == (long *)0x0) {
        *(int *)(lVar18 + 0x1b0) = *(int *)(lVar18 + 0x1b0) + 1;
        goto LAB_010d95b0;
      }
      *(long *)(lVar18 + 0x1b8) = *plVar7;
    }
    else {
      *(long *)(lVar18 + 0x1c0) = *plVar7;
    }
    *(int *)(lVar18 + 0x1a8) = *(int *)(lVar18 + 0x1a8) + 1;
  }
  plVar7[0x31] = 0;
  plVar7[0x20] = 0;
  plVar7[0x1f] = 0;
  plVar7[0x1e] = 0;
  plVar7[0x1d] = 0;
  plVar7[0x1c] = 0;
  plVar7[0x1b] = 0;
  plVar7[0x1a] = 0;
  plVar7[0x19] = 0;
  plVar7[0x18] = 0;
  plVar7[0x17] = 0;
  plVar7[0x16] = 0;
  plVar7[0x15] = 0;
  plVar7[0x14] = 0;
  plVar7[0x13] = 0;
  plVar7[0x12] = 0;
  plVar7[0x11] = 0;
  plVar7[0x10] = 0;
  plVar7[0xf] = 0;
  plVar7[0xe] = 0;
  plVar7[0xd] = 0;
  plVar7[0xc] = 0;
  plVar7[0xb] = 0;
  plVar7[10] = 0;
  plVar7[9] = 0;
  plVar7[8] = 0;
  plVar7[7] = 0;
  plVar7[6] = 0;
  plVar7[5] = 0;
  plVar7[4] = 0;
  plVar7[3] = 0;
  plVar7[2] = 0;
  plVar7[1] = 0;
  plVar7[0x22] = 0;
  plVar7[0x21] = 0;
  plVar7[0x24] = 0;
  plVar7[0x23] = 0;
  plVar7[0x26] = 0;
  plVar7[0x25] = 0;
  plVar7[0x28] = 0;
  plVar7[0x27] = 0;
  plVar7[0x2a] = 0;
  plVar7[0x29] = 0;
  plVar7[0x2c] = 0;
  plVar7[0x2b] = 0;
  plVar7[0x2e] = 0;
  plVar7[0x2d] = 0;
  plVar7[0x30] = 0;
  plVar7[0x2f] = 0;
  uStack_a8 = 0;
  local_b0 = 0;
  uStack_98 = 0;
  uStack_a0 = 0;
  lVar14 = param_1[0x17];
  uStack_b8 = 0;
  local_c0 = 0;
  lVar15 = *param_2;
  *(char *)((long)plVar7 + 0xc4) = (char)param_2[2];
  uVar2 = *(undefined1 *)((long)param_1 + 0x25);
  plVar19 = (long *)plVar7[2];
  *plVar7 = lVar18;
  plVar7[0x15] = param_3;
  *(int *)(plVar7 + 0x17) = (int)lVar14;
  *(undefined1 *)((long)plVar7 + 0x25) = uVar2;
  plVar7[0x14] = (long)plVar1;
  plVar7[0x2a] = lVar15;
  local_c8 = plVar7;
  if (plVar19 == (long *)0x0) {
    plVar19 = (long *)sqlite3VdbeCreate(plVar7);
    if (plVar19 != (long *)0x0) {
      lVar15 = *param_2;
      goto joined_r0x010d96a0;
    }
    sqlite3ParserReset(plVar7);
    if (lVar18 == 0) goto LAB_010d9c60;
  }
  else {
joined_r0x010d96a0:
    if (lVar15 != 0) {
      puVar17 = (undefined8 *)sqlite3MPrintf(lVar18,"-- TRIGGER %s");
      lVar14 = *plVar19;
      if (*(char *)(lVar14 + 99) == '\0') {
        lVar14 = plVar19[0x12] + (long)(int)plVar19[0x13] * 0x18;
        if (*(char *)(lVar14 + -0x17) == '\0') {
          if (puVar17 != (undefined8 *)0x0) {
            *(undefined8 **)(lVar14 + -8) = puVar17;
            *(undefined1 *)(lVar14 + -0x17) = 0xf9;
          }
        }
        else {
          vdbeChangeP4Full(plVar19,lVar14 + -0x18,puVar17,0xfffffff9);
        }
      }
      else if (puVar17 != (undefined8 *)0x0) {
        if (*(long *)(lVar14 + 0x2f8) == 0) {
          if (puVar17 < *(undefined8 **)(lVar14 + 0x1e8)) {
            if (puVar17 < *(undefined8 **)(lVar14 + 0x1d8)) {
              if (puVar17 < *(undefined8 **)(lVar14 + 0x1e0)) goto LAB_010d9748;
              uVar8 = *(undefined8 *)(lVar14 + 0x1c0);
              *(undefined8 **)(lVar14 + 0x1c0) = puVar17;
            }
            else {
              uVar8 = *(undefined8 *)(lVar14 + 0x1d0);
              *(undefined8 **)(lVar14 + 0x1d0) = puVar17;
            }
            *puVar17 = uVar8;
          }
          else {
LAB_010d9748:
            if (sqlite3Config != 0) {
              iVar4 = (*DAT_01118580)(puVar17);
              sqlite3Stat = sqlite3Stat - iVar4;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar17);
          }
        }
        else {
          measureAllocationSize(lVar14,puVar17);
        }
      }
    }
    if (param_2[3] == 0) {
      local_10c = 0;
    }
    else {
      lVar14 = exprDup(lVar18,param_2[3],0,0);
      if ((*(char *)(lVar18 + 99) == '\0') &&
         (iVar4 = sqlite3ResolveExprNames(&local_c8,lVar14), iVar4 == 0)) {
        local_10c = *(int *)((long)plVar7 + 0x44) - 1;
        *(uint *)((long)plVar7 + 0x44) = local_10c;
        sqlite3ExprIfFalse(plVar7,lVar14,local_10c,0x10);
      }
      else {
        local_10c = 0;
      }
      if (lVar14 != 0) {
        sqlite3ExprDeleteNN(lVar18,lVar14);
      }
    }
    pcVar20 = (char *)param_2[7];
    if (pcVar20 != (char *)0x0) {
      lVar15 = plVar7[2];
      lVar14 = *plVar7;
      do {
        uVar13 = param_4;
        if (param_4 == 0xb) {
          uVar13 = (uint)(byte)pcVar20[1];
        }
        lVar12 = *(long *)(pcVar20 + 0x48);
        *(char *)((long)plVar7 + 0xc6) = (char)uVar13;
        if (lVar12 != 0) {
          uVar8 = sqlite3MPrintf(lVar14,"-- %s");
          sqlite3VdbeAddOp4(lVar15,0xb0,0x7fffffff,1,0,uVar8,0xfffffff9);
        }
        cVar3 = *pcVar20;
        if (cVar3 == '~') {
          uVar8 = sqlite3TriggerStepSrc(plVar7,pcVar20);
          uVar9 = sqlite3SelectDup(lVar14,*(undefined8 *)(pcVar20 + 0x10),0);
          uVar10 = sqlite3IdListDup(lVar14,*(undefined8 *)(pcVar20 + 0x38));
          uVar2 = *(undefined1 *)((long)plVar7 + 0xc6);
          uVar11 = sqlite3UpsertDup(lVar14,*(undefined8 *)(pcVar20 + 0x40));
          sqlite3Insert(plVar7,uVar8,uVar9,uVar10,uVar2,uVar11);
LAB_010d9a38:
          iVar4 = *(int *)(lVar15 + 0x98);
          if (iVar4 < *(int *)(lVar15 + 0x9c)) {
            puVar16 = (undefined1 *)(*(long *)(lVar15 + 0x90) + (long)iVar4 * 0x18);
            *(int *)(lVar15 + 0x98) = iVar4 + 1;
            *puVar16 = 0x81;
            *(undefined8 *)(puVar16 + 9) = 0;
            *(undefined8 *)(puVar16 + 1) = 0;
            *(undefined8 *)(puVar16 + 0x10) = 0;
          }
          else {
            growOp3(lVar15,0x81,0,0,0);
          }
        }
        else {
          if (cVar3 == '\x7f') {
            uVar8 = sqlite3TriggerStepSrc(plVar7,pcVar20);
            if (*(long *)(pcVar20 + 0x28) == 0) {
              uVar9 = 0;
            }
            else {
              uVar9 = exprDup(lVar14,*(long *)(pcVar20 + 0x28),0,0);
            }
            sqlite3DeleteFrom(plVar7,uVar8,uVar9);
            goto LAB_010d9a38;
          }
          if (cVar3 == -0x80) {
            uVar8 = sqlite3TriggerStepSrc(plVar7,pcVar20);
            uVar9 = sqlite3ExprListDup(lVar14,*(undefined8 *)(pcVar20 + 0x30),0);
            if (*(long *)(pcVar20 + 0x28) == 0) {
              uVar10 = 0;
            }
            else {
              uVar10 = exprDup(lVar14,*(long *)(pcVar20 + 0x28),0,0);
            }
            sqlite3Update(plVar7,uVar8,uVar9,uVar10,*(undefined1 *)((long)plVar7 + 0xc6),0);
            goto LAB_010d9a38;
          }
          lVar12 = sqlite3SelectDup(lVar14,*(undefined8 *)(pcVar20 + 0x10),0);
          local_90[0] = 4;
          local_78 = 0;
          *(undefined8 *)((ulong)local_90 | 4) = 0;
          ((undefined8 *)((ulong)local_90 | 4))[1] = 0;
          sqlite3Select(plVar7,lVar12,local_90);
          if (lVar12 != 0) {
            clearSelect(lVar14,lVar12,1);
          }
        }
        pcVar20 = *(char **)(pcVar20 + 0x50);
      } while (pcVar20 != (char *)0x0);
    }
    if (local_10c != 0) {
      lVar14 = plVar19[3];
      if (*(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48) < 0) {
        resizeResolveLabel(lVar14,plVar19);
      }
      else {
        *(int *)(*(long *)(lVar14 + 0x50) + (long)(int)~local_10c * 4) = (int)plVar19[0x13];
      }
    }
    iVar4 = (int)plVar19[0x13];
    if (iVar4 < *(int *)((long)plVar19 + 0x9c)) {
      puVar16 = (undefined1 *)(plVar19[0x12] + (long)iVar4 * 0x18);
      *(int *)(plVar19 + 0x13) = iVar4 + 1;
      *puVar16 = 0x45;
      *(undefined8 *)(puVar16 + 9) = 0;
      *(undefined8 *)(puVar16 + 1) = 0;
      *(undefined8 *)(puVar16 + 0x10) = 0;
    }
    else {
      growOp3(plVar19,0x45,0,0,0);
    }
    if ((int)param_1[6] == 0) {
      lVar14 = plVar7[6];
      lVar15 = plVar7[3];
      param_1[1] = plVar7[1];
      *(int *)(param_1 + 6) = (int)lVar14;
      *(int *)(param_1 + 3) = (int)lVar15;
    }
    else {
      puVar17 = (undefined8 *)plVar7[1];
      if (puVar17 != (undefined8 *)0x0) {
        lVar14 = *plVar7;
        if (lVar14 == 0) {
LAB_010d9b78:
          if (sqlite3Config != 0) {
            iVar4 = (*DAT_01118580)(puVar17);
            sqlite3Stat = sqlite3Stat - iVar4;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar17);
        }
        else if (*(long *)(lVar14 + 0x2f8) == 0) {
          if (*(undefined8 **)(lVar14 + 0x1e8) <= puVar17) goto LAB_010d9b78;
          if (puVar17 < *(undefined8 **)(lVar14 + 0x1d8)) {
            if (puVar17 < *(undefined8 **)(lVar14 + 0x1e0)) goto LAB_010d9b78;
            uVar8 = *(undefined8 *)(lVar14 + 0x1c0);
            *(undefined8 **)(lVar14 + 0x1c0) = puVar17;
            *puVar17 = uVar8;
          }
          else {
            uVar8 = *(undefined8 *)(lVar14 + 0x1d0);
            *(undefined8 **)(lVar14 + 0x1d0) = puVar17;
            *puVar17 = uVar8;
          }
        }
        else {
          measureAllocationSize(lVar14,puVar17);
        }
      }
    }
    if ((*(char *)(lVar18 + 99) == '\0') && ((int)param_1[6] == 0)) {
      lVar15 = plVar19[0x12];
      resolveP2Values(plVar19,plVar1 + 0x10);
      lVar14 = plVar19[0x13];
      plVar19[0x12] = 0;
      *plVar6 = lVar15;
      *(int *)(plVar6 + 1) = (int)lVar14;
    }
    uVar8 = *(undefined8 *)((long)plVar7 + 0x34);
    plVar6[4] = (long)param_2;
    uVar8 = NEON_rev64(uVar8,4);
    *(undefined8 *)((long)plVar6 + 0xc) = uVar8;
    *(undefined4 *)((long)puVar5 + 0x1c) = *(undefined4 *)((long)plVar7 + 0xbc);
    *(int *)(puVar5 + 4) = (int)plVar7[0x18];
    sqlite3VdbeDelete(plVar19);
    sqlite3ParserReset(plVar7);
  }
  if (*(long *)(lVar18 + 0x2f8) != 0) {
    measureAllocationSize(lVar18,plVar7);
    return puVar5;
  }
  if (*(long **)(lVar18 + 0x1e8) <= plVar7) {
LAB_010d9c60:
    if (sqlite3Config != 0) {
      iVar4 = (*DAT_01118580)(plVar7);
      sqlite3Stat = sqlite3Stat - iVar4;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar7);
    return puVar5;
  }
  if (plVar7 < *(long **)(lVar18 + 0x1d8)) {
    if (plVar7 < *(long **)(lVar18 + 0x1e0)) goto LAB_010d9c60;
    lVar14 = *(long *)(lVar18 + 0x1c0);
    *(long **)(lVar18 + 0x1c0) = plVar7;
  }
  else {
    lVar14 = *(long *)(lVar18 + 0x1d0);
    *(long **)(lVar18 + 0x1d0) = plVar7;
  }
  *plVar7 = lVar14;
  return puVar5;
}

