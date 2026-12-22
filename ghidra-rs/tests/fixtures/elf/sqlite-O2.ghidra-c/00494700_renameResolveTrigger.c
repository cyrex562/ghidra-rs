
ulong renameResolveTrigger(long *param_1)

{
  int iVar1;
  long lVar2;
  undefined1 auVar3 [16];
  uint uVar4;
  int iVar5;
  uint uVar6;
  long lVar7;
  ulong uVar8;
  int *piVar9;
  byte bVar10;
  bool bVar11;
  bool bVar12;
  undefined8 *puVar13;
  long lVar14;
  bool bVar15;
  int *piVar16;
  long in_FS_OFFSET;
  long *local_78;
  int *local_70;
  undefined8 *puStack_68;
  undefined1 local_60 [16];
  undefined1 local_50 [16];
  long local_40;
  
  lVar14 = param_1[0x29];
  lVar2 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_70 = (int *)0x0;
  puStack_68 = (undefined8 *)0x0;
  local_60 = (undefined1  [16])0x0;
  local_50 = (undefined1  [16])0x0;
  puVar13 = *(undefined8 **)(lVar2 + 0x20);
  if (*(long *)(lVar14 + 0x30) == 0) {
    puVar13 = puVar13 + -0x20000;
  }
  else {
    lVar7 = puVar13[3];
    while (*(long *)(lVar14 + 0x30) != lVar7) {
      lVar7 = puVar13[7];
      puVar13 = puVar13 + 4;
    }
  }
  local_78 = param_1;
  lVar7 = sqlite3FindTable(lVar2,*(undefined8 *)(lVar14 + 8),*puVar13);
  param_1[0x15] = lVar7;
  *(undefined1 *)((long)param_1 + 0xc4) = *(undefined1 *)(lVar14 + 0x10);
  if ((lVar7 == 0) || (uVar8 = sqlite3ViewGetColumnNames(param_1,lVar7), (int)uVar8 == 0)) {
    if (*(long *)(lVar14 + 0x18) == 0) {
      bVar10 = 1;
      uVar8 = 0;
    }
    else {
      uVar8 = sqlite3ResolveExprNames(&local_78);
      bVar10 = ((byte)uVar8 ^ 1) & 1;
    }
    lVar14 = *(long *)(lVar14 + 0x38);
    bVar15 = (bool)(lVar14 != 0 & bVar10);
    if (bVar15 != false) {
      do {
        if (((*(long *)(lVar14 + 0x10) != 0) &&
            (sqlite3SelectPrep(param_1,*(long *)(lVar14 + 0x10),&local_78), (int)param_1[6] != 0))
           && (uVar8 = (ulong)*(uint *)(param_1 + 3), *(uint *)(param_1 + 3) != 0)) break;
        if (*(long *)(lVar14 + 0x18) == 0) {
          uVar8 = 0;
          bVar12 = bVar15;
        }
        else {
          piVar9 = (int *)sqlite3TriggerStepSrc(param_1,lVar14);
          if (piVar9 == (int *)0x0) {
LAB_0049486a:
            uVar8 = 7;
            break;
          }
          piVar16 = piVar9 + 2;
          iVar5 = 0;
          if (*piVar9 < 1) {
LAB_00494968:
            if (*(char *)(lVar2 + 99) != '\0') {
              local_70 = (int *)0x0;
              sqlite3SrcListDelete(lVar2,piVar9);
              goto LAB_0049486a;
            }
            local_70 = piVar9;
            if ((*(long *)(lVar14 + 0x28) != 0) &&
               (iVar5 = sqlite3ResolveExprNames(&local_78), iVar5 != 0)) {
LAB_004949b0:
              local_70 = (int *)0x0;
              sqlite3SrcListDelete(lVar2,piVar9);
              uVar8 = 1;
              break;
            }
            uVar8 = sqlite3ResolveExprListNames(&local_78,*(undefined8 *)(lVar14 + 0x30));
            puVar13 = *(undefined8 **)(lVar14 + 0x40);
            uVar6 = (uint)uVar8;
            if (puVar13 == (undefined8 *)0x0) {
              bVar12 = (bool)((byte)(uVar8 >> 1) & 1 ^ 1);
            }
            else {
              if (uVar6 != 0) {
                local_70 = (int *)0x0;
                sqlite3SrcListDelete(lVar2,piVar9);
                uVar8 = 2;
                break;
              }
              puVar13[8] = piVar9;
              local_50._0_4_ = 0x200;
              puStack_68 = puVar13;
              iVar5 = sqlite3ResolveExprListNames(&local_78,*puVar13);
              if ((iVar5 == 0) &&
                 (iVar5 = sqlite3ResolveExprListNames(&local_78,puVar13[2]), iVar5 == 0)) {
                uVar6 = sqlite3ResolveExprNames(&local_78,puVar13[3]);
                bVar12 = false;
                if (uVar6 == 0) {
                  uVar6 = sqlite3ResolveExprNames(&local_78,puVar13[1]);
                  bVar12 = (bool)(((byte)uVar6 ^ 1) & 1);
                }
              }
              else {
                bVar12 = false;
                uVar6 = 2;
              }
              auVar3._12_4_ = 0;
              auVar3._0_12_ = local_50._4_12_;
              local_50 = auVar3 << 0x20;
            }
          }
          else {
            do {
              iVar1 = *(int *)((long)param_1 + 0x34);
              lVar7 = *(long *)(piVar16 + 10);
              *(int *)((long)param_1 + 0x34) = iVar1 + 1;
              piVar16[0x10] = iVar1;
              if (lVar7 == 0) {
                lVar7 = sqlite3LocateTableItem(param_1,0,piVar16);
                *(long *)(piVar16 + 8) = lVar7;
                if (lVar7 == 0) goto LAB_004949b0;
                *(int *)(lVar7 + 0x2c) = *(int *)(lVar7 + 0x2c) + 1;
                uVar6 = sqlite3ViewGetColumnNames(param_1,lVar7);
                bVar12 = uVar6 == 0;
                uVar4 = uVar6;
                bVar11 = bVar12;
                if (*piVar9 <= iVar5 + 1) break;
              }
              else {
                sqlite3SelectPrep(param_1,lVar7,0);
                sqlite3ExpandSubquery(param_1,piVar16);
                sqlite3SelectPrep(param_1,*(undefined8 *)
                                           ((long)(iVar5 + -1) * 0x70 + *(long *)(lVar14 + 0x20) +
                                           0x30),0);
                uVar6 = 0;
                uVar4 = 0;
                bVar11 = bVar15;
                bVar12 = bVar15;
                if (*piVar9 <= iVar5 + 1) break;
              }
              uVar6 = uVar4;
              iVar5 = iVar5 + 1;
              piVar16 = piVar16 + 0x1c;
              bVar12 = false;
            } while (bVar11 != false);
            if (uVar6 == 0) goto LAB_00494968;
          }
          local_70 = (int *)0x0;
          sqlite3SrcListDelete(lVar2,piVar9);
          uVar8 = (ulong)uVar6;
        }
        lVar14 = *(long *)(lVar14 + 0x50);
        if ((lVar14 == 0) || (bVar12 == false)) break;
      } while( true );
    }
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar8;
}

