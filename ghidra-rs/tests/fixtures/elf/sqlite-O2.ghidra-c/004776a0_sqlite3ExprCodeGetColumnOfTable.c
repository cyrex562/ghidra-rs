
void sqlite3ExprCodeGetColumnOfTable
               (long *param_1,long param_2,ulong param_3,ulong param_4,undefined4 param_5)

{
  ushort uVar1;
  undefined4 uVar2;
  int *piVar3;
  code *pcVar4;
  uint uVar5;
  undefined8 *puVar6;
  long lVar7;
  long lVar8;
  char cVar9;
  short sVar10;
  int iVar11;
  undefined8 uVar12;
  long lVar13;
  long in_FS_OFFSET;
  long local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 == 0) {
    if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3VdbeAddOp3(param_1,0x5c,param_3,param_4,param_5);
      return;
    }
    goto LAB_00477a6a;
  }
  iVar11 = (int)param_4;
  if ((iVar11 < 0) || (*(short *)(param_2 + 0x34) == iVar11)) {
    if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3VdbeAddOp3(param_1,0x85,param_3,param_5,0);
      return;
    }
    goto LAB_00477a6a;
  }
  lVar13 = (long)iVar11 * 0x10;
  if (*(char *)(param_2 + 0x3f) == '\x01') {
    uVar12 = 0xac;
LAB_00477745:
    sqlite3VdbeAddOp3(param_1,uVar12,param_3,param_4,param_5);
    lVar7 = *(long *)(param_2 + 8) + lVar13;
    cVar9 = *(char *)(lVar7 + 9);
    if (*(char *)(param_2 + 0x3f) == '\x02') {
      if (cVar9 == 'E') goto LAB_00477939;
    }
    else {
      local_18 = 0;
      uVar1 = *(ushort *)(lVar7 + 0xc);
      if ((((uVar1 != 0) && (*(char *)(param_2 + 0x3f) == '\0')) &&
          (piVar3 = *(int **)(param_2 + 0x50), piVar3 != (int *)0x0)) &&
         (((int)(uint)uVar1 <= *piVar3 && (*(long *)(piVar3 + (long)(int)(uVar1 - 1) * 6 + 2) != 0))
         )) {
        valueFromExpr_constprop_0
                  (*param_1,*(long *)(piVar3 + (long)(int)(uVar1 - 1) * 6 + 2),
                   *(undefined1 *)(*param_1 + 0x60),cVar9,&local_18);
        if (local_18 != 0) {
          if (*(char *)(*param_1 + 99) != '\0') {
            if (*(long *)(*param_1 + 0x2f8) == 0) {
              sqlite3ValueFree_part_0(local_18);
            }
            else {
              freeP4Mem();
            }
            cVar9 = *(char *)(*(long *)(param_2 + 8) + 9 + lVar13);
            goto LAB_0047782d;
          }
          lVar7 = (long)(int)param_1[0x13] * 3 + -3;
          lVar8 = param_1[0x12];
          *(undefined1 *)(lVar8 + 1 + lVar7 * 8) = 0xf5;
          *(long *)(lVar8 + 0x10 + lVar7 * 8) = local_18;
        }
        cVar9 = *(char *)(*(long *)(param_2 + 8) + 9 + lVar13);
      }
LAB_0047782d:
      if ((cVar9 == 'E') && (*(char *)(param_2 + 0x3f) != '\x01')) {
LAB_00477939:
        if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
          sqlite3VdbeAddOp3(param_1,0x55,param_5,0,0);
          return;
        }
        goto LAB_00477a6a;
      }
    }
  }
  else {
    puVar6 = (undefined8 *)(*(long *)(param_2 + 8) + lVar13);
    uVar1 = *(ushort *)((long)puVar6 + 0xe);
    if ((uVar1 & 0x20) == 0) {
      sVar10 = (short)param_4;
      if ((*(uint *)(param_2 + 0x30) & 0x80) == 0) {
        if (((*(uint *)(param_2 + 0x30) & 0x20) != 0) && (-1 < sVar10)) {
          uVar5 = sqlite3TableColumnToStorage_part_0(param_2,(int)sVar10);
          param_3 = param_3 & 0xffffffff;
          param_4 = (ulong)uVar5;
        }
        param_4 = (ulong)(uint)(int)(short)param_4;
      }
      else {
        lVar7 = *(long *)(param_2 + 0x10);
        while( true ) {
          if (lVar7 == 0) {
                    /* WARNING: Does not return */
            pcVar4 = (code *)invalidInstructionException();
            (*pcVar4)();
          }
          if ((*(byte *)(lVar7 + 99) & 3) == 2) break;
          lVar7 = *(long *)(lVar7 + 0x28);
        }
        if (*(ushort *)(lVar7 + 0x60) != 0) {
          lVar8 = 0;
          do {
            if (*(short *)(*(long *)(lVar7 + 8) + lVar8 * 2) == sVar10) {
              param_4 = (ulong)(uint)(int)(short)lVar8;
              goto LAB_00477740;
            }
            lVar8 = lVar8 + 1;
          } while ((int)lVar8 < (int)(uint)*(ushort *)(lVar7 + 0x60));
        }
        param_4 = 0xffffffff;
      }
LAB_00477740:
      uVar12 = 0x5c;
      goto LAB_00477745;
    }
    lVar13 = param_1[3];
    if ((uVar1 & 0x100) != 0) {
      if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3ErrorMsg(lVar13,"generated column loop on \"%s\"",*puVar6);
        return;
      }
      goto LAB_00477a6a;
    }
    uVar2 = *(undefined4 *)(lVar13 + 0x40);
    *(ushort *)((long)puVar6 + 0xe) = uVar1 | 0x100;
    *(int *)(lVar13 + 0x40) = (int)param_3 + 1;
    sqlite3ExprCodeGeneratedColumn(lVar13,param_2,puVar6,param_5);
    *(undefined4 *)(lVar13 + 0x40) = uVar2;
    *(ushort *)((long)puVar6 + 0xe) = *(ushort *)((long)puVar6 + 0xe) & 0xfeff;
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_00477a6a:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

