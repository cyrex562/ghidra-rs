
void renameQuotefixFunc(long *param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  char *pcVar6;
  ulong uVar7;
  long lVar8;
  undefined8 uVar9;
  undefined8 *puVar10;
  int *piVar11;
  undefined8 *puVar12;
  long lVar13;
  long lVar14;
  long *plVar15;
  long lVar16;
  undefined8 uVar17;
  undefined1 *local_250;
  code *pcStack_248;
  code *local_240;
  undefined8 uStack_238;
  undefined8 local_230;
  undefined8 **ppuStack_228;
  undefined8 *local_220;
  undefined8 uStack_218;
  undefined8 uStack_210;
  undefined8 uStack_208;
  undefined1 auStack_1f8 [24];
  uint local_1e0;
  long local_c0;
  long local_b8;
  undefined8 local_b0;
  
  lVar5 = *param_3;
  lVar13 = *(long *)(*param_1 + 0x28);
  if (lVar5 == 0) {
LAB_010ee6b0:
    lVar14 = 0;
    lVar5 = param_3[1];
    if (lVar5 != 0) goto LAB_010ee6bc;
LAB_010ee6f4:
    lVar5 = 0;
  }
  else {
    if ((((*(ushort *)(lVar5 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar5 + 10) == '\x01')) {
      lVar14 = *(long *)(lVar5 + 0x10);
      lVar5 = param_3[1];
    }
    else {
      if ((*(ushort *)(lVar5 + 8) & 1) != 0) goto LAB_010ee6b0;
      lVar14 = valueToText(lVar5,1);
      lVar5 = param_3[1];
    }
    if (lVar5 == 0) goto LAB_010ee6f4;
LAB_010ee6bc:
    if ((((*(ushort *)(lVar5 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar5 + 10) == '\x01')) {
      lVar5 = *(long *)(lVar5 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar5 + 8) & 1) != 0) goto LAB_010ee6f4;
      lVar5 = valueToText(lVar5,1);
    }
  }
  uVar7 = (ulong)*(uint *)(lVar13 + 0x28);
  uVar17 = *(undefined8 *)(lVar13 + 0x1f0);
  *(undefined8 *)(lVar13 + 0x1f0) = 0;
  if (0 < (int)*(uint *)(lVar13 + 0x28)) {
    puVar10 = (undefined8 *)(*(long *)(lVar13 + 0x20) + 8);
    do {
      puVar12 = (undefined8 *)*puVar10;
      if (puVar12 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar12[1] + 8) = *puVar12;
      }
      uVar7 = uVar7 - 1;
      puVar10 = puVar10 + 4;
    } while (uVar7 != 0);
  }
  if ((lVar14 == 0) || (lVar5 == 0)) goto LAB_010eeaa0;
  uVar2 = renameParseSql(auStack_1f8,lVar14,lVar13,lVar5,0);
  if (uVar2 == 0) {
    pcStack_248 = renameQuotefixExprCb;
    local_240 = renameColumnSelectCb;
    uStack_238 = 0;
    ppuStack_228 = &local_220;
    local_230 = 0;
    uStack_218 = 0;
    local_220 = (undefined8 *)0x0;
    uStack_208 = 0;
    uStack_210 = 0;
    local_250 = auStack_1f8;
    if (local_c0 == 0) {
      if (local_b8 == 0) {
        uVar2 = renameResolveTrigger(auStack_1f8);
        puVar10 = local_220;
        if (uVar2 != 0) goto joined_r0x010ee94c;
        renameWalkTrigger(&local_250,local_b0);
      }
      else {
        piVar11 = *(int **)(local_b8 + 0x50);
        if ((piVar11 != (int *)0x0) && (iVar4 = *piVar11, 0 < iVar4)) {
          plVar15 = (long *)(piVar11 + 2);
          for (; ((*plVar15 == 0 || (iVar3 = walkExpr(&local_250), iVar3 == 0)) && (1 < iVar4));
              iVar4 = iVar4 + -1) {
            plVar15 = plVar15 + 3;
          }
        }
        if (*(long *)(local_b8 + 0x48) != 0) {
          walkExpr(&local_250);
        }
      }
    }
    else if (*(char *)(local_c0 + 0x3f) == '\x02') {
      lVar14 = *(long *)(local_c0 + 0x40);
      local_1e0 = 0;
      *(uint *)(lVar14 + 4) = *(uint *)(lVar14 + 4) & 0xffdfffff;
      sqlite3SelectPrep(auStack_1f8,lVar14,0);
      uVar2 = local_1e0;
      if (*(char *)(lVar13 + 99) != '\0') {
        uVar2 = 7;
      }
      puVar10 = local_220;
      if (uVar2 != 0) goto joined_r0x010ee94c;
      sqlite3WalkSelect(&local_250,lVar14);
    }
    else {
      piVar11 = *(int **)(local_c0 + 0x20);
      if ((piVar11 != (int *)0x0) && (iVar4 = *piVar11, 0 < iVar4)) {
        plVar15 = (long *)(piVar11 + 2);
        for (; ((*plVar15 == 0 || (iVar3 = walkExpr(&local_250), iVar3 == 0)) && (1 < iVar4));
            iVar4 = iVar4 + -1) {
          plVar15 = plVar15 + 3;
        }
      }
      if (0 < *(short *)(local_c0 + 0x36)) {
        lVar14 = 0;
        lVar16 = 0xc;
        lVar8 = local_c0;
        do {
          uVar1 = *(ushort *)(*(long *)(lVar8 + 8) + lVar16);
          if ((uVar1 != 0) && (*(char *)(lVar8 + 0x3f) == '\0')) {
            piVar11 = *(int **)(lVar8 + 0x50);
            if ((piVar11 != (int *)0x0) &&
               (((int)(uint)uVar1 <= *piVar11 && (*(long *)(piVar11 + (ulong)uVar1 * 6 + -4) != 0)))
               ) {
              walkExpr(&local_250);
              lVar8 = local_c0;
            }
          }
          lVar14 = lVar14 + 1;
          lVar16 = lVar16 + 0x10;
        } while (lVar14 < *(short *)(lVar8 + 0x36));
      }
    }
    uVar2 = renameEditSql(param_1,&local_220,lVar5,0,0);
    puVar10 = local_220;
joined_r0x010ee94c:
    if (puVar10 == (undefined8 *)0x0) goto LAB_010eea0c;
    puVar12 = (undefined8 *)puVar10[3];
    if (lVar13 != 0) {
      if (*(long *)(lVar13 + 0x2f8) != 0) {
        measureAllocationSize(lVar13,puVar10);
        puVar10 = puVar12;
        goto joined_r0x010ee94c;
      }
      if (*(undefined8 **)(lVar13 + 0x1e8) <= puVar10) goto LAB_010ee9b0;
      if (*(undefined8 **)(lVar13 + 0x1d8) <= puVar10) {
        uVar9 = *(undefined8 *)(lVar13 + 0x1d0);
        *(undefined8 **)(lVar13 + 0x1d0) = puVar10;
        *puVar10 = uVar9;
        puVar10 = puVar12;
        goto joined_r0x010ee94c;
      }
      if (*(undefined8 **)(lVar13 + 0x1e0) <= puVar10) {
        uVar9 = *(undefined8 *)(lVar13 + 0x1c0);
        *(undefined8 **)(lVar13 + 0x1c0) = puVar10;
        *puVar10 = uVar9;
        puVar10 = puVar12;
        goto joined_r0x010ee94c;
      }
    }
LAB_010ee9b0:
    if (sqlite3Config != 0) {
      iVar4 = (*DAT_01118580)(puVar10);
      sqlite3Stat = sqlite3Stat - iVar4;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar10);
    puVar10 = puVar12;
    goto joined_r0x010ee94c;
  }
LAB_010eea10:
  *(uint *)((long)param_1 + 0x24) = uVar2;
  if ((*(ushort *)(*param_1 + 8) & 1) != 0) {
    if (uVar2 == 0x204) {
      pcVar6 = "abort due to ROLLBACK";
    }
    else if (uVar2 == 0x65) {
      pcVar6 = "no more rows available";
    }
    else if (uVar2 == 100) {
      pcVar6 = "another row available";
    }
    else {
      uVar2 = uVar2 & 0xff;
      if ((uVar2 < 0x1d) && ((1L << ((ulong)uVar2 & 0x3f) & 0x1410004U) == 0)) {
        pcVar6 = (&sqlite3ErrStr_aMsg)[uVar2];
      }
      else {
        pcVar6 = "unknown error";
      }
    }
    sqlite3VdbeMemSetStr(*param_1,pcVar6,0xffffffffffffffff,1,0);
  }
  goto LAB_010eea98;
LAB_010eea0c:
  if (uVar2 != 0) goto LAB_010eea10;
LAB_010eea98:
  renameParseCleanup(auStack_1f8);
LAB_010eeaa0:
  *(undefined8 *)(lVar13 + 0x1f0) = uVar17;
  return;
}

