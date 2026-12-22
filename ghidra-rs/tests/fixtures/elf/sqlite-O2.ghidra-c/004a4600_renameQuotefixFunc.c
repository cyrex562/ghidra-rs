
void renameQuotefixFunc(long *param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  long lVar2;
  undefined8 *puVar3;
  int *piVar4;
  bool bVar5;
  int iVar6;
  long lVar7;
  long lVar8;
  int iVar9;
  long *plVar10;
  undefined8 uVar11;
  long lVar12;
  long in_FS_OFFSET;
  undefined1 local_228 [16];
  undefined1 local_218 [16];
  undefined1 *local_208;
  code *local_200;
  code *pcStack_1f8;
  undefined1 local_1f0 [16];
  undefined1 *local_1e0;
  undefined1 local_1d8 [24];
  int local_1c0;
  long local_a0;
  long local_98;
  undefined8 local_90;
  long local_40;
  
  lVar8 = *param_3;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar2 = *(long *)(*param_1 + 0x28);
  lVar7 = 0;
  if (lVar8 != 0) {
    if (((~*(ushort *)(lVar8 + 8) & 0x202) == 0) && (*(char *)(lVar8 + 10) == '\x01')) {
      lVar7 = *(long *)(lVar8 + 0x10);
    }
    else if ((*(ushort *)(lVar8 + 8) & 1) == 0) {
      lVar7 = valueToText(lVar8,1);
    }
    else {
      lVar7 = 0;
    }
  }
  lVar8 = param_3[1];
  if (lVar8 == 0) {
LAB_004a4738:
    iVar6 = *(int *)(lVar2 + 0x28);
    uVar11 = *(undefined8 *)(lVar2 + 0x1f0);
    bVar5 = false;
    lVar8 = 0;
    *(undefined8 *)(lVar2 + 0x1f0) = 0;
    if (iVar6 < 1) goto LAB_004a4703;
LAB_004a46c5:
    iVar9 = 0;
    plVar10 = (long *)(*(long *)(lVar2 + 0x20) + 8);
    do {
      puVar3 = (undefined8 *)*plVar10;
      if (puVar3 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar3[1] + 8) = *puVar3;
      }
      iVar9 = iVar9 + 1;
      plVar10 = plVar10 + 4;
    } while (iVar9 < iVar6);
  }
  else {
    if (((~*(ushort *)(lVar8 + 8) & 0x202) == 0) && (*(char *)(lVar8 + 10) == '\x01')) {
      lVar8 = *(long *)(lVar8 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar8 + 8) & 1) != 0) goto LAB_004a4738;
      lVar8 = valueToText(lVar8,1);
    }
    iVar6 = *(int *)(lVar2 + 0x28);
    uVar11 = *(undefined8 *)(lVar2 + 0x1f0);
    *(undefined8 *)(lVar2 + 0x1f0) = 0;
    bVar5 = lVar7 != 0 && lVar8 != 0;
    if (0 < iVar6) goto LAB_004a46c5;
  }
  if (!bVar5) goto LAB_004a4703;
  iVar6 = renameParseSql(local_1d8,lVar7,lVar2,lVar8,0);
  if (iVar6 == 0) {
    local_228 = (undefined1  [16])0x0;
    local_218 = (undefined1  [16])0x0;
    local_1f0 = (undefined1  [16])0x0;
    local_200 = renameQuotefixExprCb;
    pcStack_1f8 = renameColumnSelectCb;
    local_208 = local_1d8;
    local_1e0 = local_228;
    if (local_a0 == 0) {
      if (local_98 != 0) {
        piVar4 = *(int **)(local_98 + 0x50);
        if ((piVar4 != (int *)0x0) && (iVar6 = *piVar4, 0 < iVar6)) {
          plVar10 = (long *)(piVar4 + 2);
          do {
            if ((*plVar10 != 0) && (iVar9 = walkExpr(&local_208), iVar9 != 0)) break;
            plVar10 = plVar10 + 3;
          } while (plVar10 != (long *)(piVar4 + (ulong)(iVar6 - 1) * 6 + 8));
        }
        if (*(long *)(local_98 + 0x48) != 0) {
          walkExpr(&local_208);
        }
LAB_004a48b9:
        iVar6 = renameEditSql(param_1,local_228,lVar8,0,0);
        lVar8 = local_228._0_8_;
        goto joined_r0x004a48d9;
      }
      iVar6 = renameResolveTrigger(local_1d8);
      if (iVar6 == 0) {
        renameWalkTrigger(&local_208,local_90);
        goto LAB_004a48b9;
      }
LAB_004a4a2b:
      lVar8 = local_228._0_8_;
    }
    else {
      if (*(char *)(local_a0 + 0x3f) != '\x02') {
        piVar4 = *(int **)(local_a0 + 0x20);
        if ((piVar4 != (int *)0x0) && (iVar6 = *piVar4, 0 < iVar6)) {
          plVar10 = (long *)(piVar4 + 2);
          do {
            if ((*plVar10 != 0) && (iVar9 = walkExpr(&local_208), iVar9 != 0)) break;
            plVar10 = plVar10 + 3;
          } while ((long *)(piVar4 + (ulong)(iVar6 - 1) * 6 + 8) != plVar10);
        }
        lVar12 = 0;
        lVar7 = local_a0;
        if (0 < *(short *)(local_a0 + 0x36)) {
          do {
            uVar1 = *(ushort *)(lVar12 * 0x10 + *(long *)(lVar7 + 8) + 0xc);
            if ((uVar1 != 0) && (*(char *)(lVar7 + 0x3f) == '\0')) {
              piVar4 = *(int **)(lVar7 + 0x50);
              if (piVar4 != (int *)0x0) {
                if (((int)(uint)uVar1 <= *piVar4) &&
                   (*(long *)(piVar4 + (long)(int)(uVar1 - 1) * 6 + 2) != 0)) {
                  walkExpr(&local_208);
                  lVar7 = local_a0;
                }
              }
            }
            lVar12 = lVar12 + 1;
          } while ((int)lVar12 < (int)*(short *)(lVar7 + 0x36));
        }
        goto LAB_004a48b9;
      }
      lVar7 = *(long *)(local_a0 + 0x40);
      *(uint *)(lVar7 + 4) = *(uint *)(lVar7 + 4) & 0xffdfffff;
      local_1c0 = 0;
      sqlite3SelectPrep(local_1d8,lVar7,0);
      if (*(char *)(lVar2 + 99) == '\0') {
        iVar6 = local_1c0;
        if (local_1c0 == 0) {
          sqlite3WalkSelect(&local_208,lVar7);
          goto LAB_004a48b9;
        }
        goto LAB_004a4a2b;
      }
      iVar6 = 7;
      lVar8 = local_228._0_8_;
    }
    if (lVar8 == 0) goto LAB_004a48f9;
    do {
      lVar7 = *(long *)(lVar8 + 0x18);
      sqlite3DbFreeNN(lVar2,lVar8);
      lVar8 = lVar7;
joined_r0x004a48d9:
    } while (lVar8 != 0);
    if (iVar6 != 0) goto LAB_004a48f9;
  }
  else {
LAB_004a48f9:
    sqlite3_result_error_code(param_1,iVar6);
  }
  renameParseCleanup(local_1d8);
LAB_004a4703:
  *(undefined8 *)(lVar2 + 0x1f0) = uVar11;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

