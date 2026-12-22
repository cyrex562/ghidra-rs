
void sqlite3ComputeGeneratedColumns(long param_1,int param_2,long param_3)

{
  ushort uVar1;
  ushort uVar2;
  long *plVar3;
  int *piVar4;
  bool bVar5;
  char cVar6;
  short sVar7;
  char *pcVar8;
  char *pcVar9;
  uint uVar10;
  ushort *puVar11;
  long lVar12;
  undefined8 *puVar13;
  ulong uVar14;
  int iVar15;
  undefined8 *puVar16;
  long in_FS_OFFSET;
  undefined1 local_78 [8];
  code *local_70;
  undefined8 uStack_68;
  undefined8 local_60;
  ushort local_54;
  long local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  sqlite3TableAffinity(*(undefined8 *)(param_1 + 0x10),param_3,param_2);
  if ((*(byte *)(param_3 + 0x30) & 0x40) != 0) {
    plVar3 = *(long **)(param_1 + 0x10);
    pcVar8 = &dummy_68;
    cVar6 = dummy_68;
    if (*(char *)(*plVar3 + 99) == '\0') {
      pcVar8 = (char *)(plVar3[0x12] + (long)((int)plVar3[0x13] + -1) * 0x18);
      cVar6 = *pcVar8;
    }
    if (cVar6 == '^') {
      pcVar8 = *(char **)(pcVar8 + 0x10);
      if (*pcVar8 != '\0') {
        lVar12 = 0;
        iVar15 = 0;
        pcVar9 = pcVar8;
        do {
          uVar1 = *(ushort *)(*(long *)(param_3 + 8) + 0xe + lVar12);
          if ((uVar1 & 0x20) == 0) {
            if ((uVar1 & 0x40) != 0) {
              *pcVar9 = '@';
            }
            iVar15 = iVar15 + 1;
          }
          lVar12 = lVar12 + 0x10;
          pcVar9 = pcVar8 + iVar15;
        } while (*pcVar9 != '\0');
      }
    }
    else if (cVar6 == ']') {
      pcVar8[0xc] = '\x01';
      pcVar8[0xd] = '\0';
      pcVar8[0xe] = '\0';
      pcVar8[0xf] = '\0';
    }
  }
  uVar1 = *(ushort *)(param_3 + 0x36);
  uVar10 = (uint)uVar1;
  if (0 < (short)uVar1) {
    lVar12 = *(long *)(param_3 + 8);
    puVar11 = (ushort *)(lVar12 + 0xe);
    do {
      if ((*puVar11 & 0x60) != 0) {
        *puVar11 = *puVar11 | 0x80;
      }
      puVar11 = puVar11 + 8;
    } while ((ushort *)(lVar12 + 0x1e + (ulong)((int)(short)uVar1 - 1) * 0x10) != puVar11);
  }
  local_60 = 0;
  local_70 = exprColumnFlagUnion;
  uStack_68 = 0;
  *(int *)(param_1 + 0x40) = -param_2;
  local_50 = param_3;
  do {
    if ((short)uVar10 < 1) goto LAB_00477c3f;
    uVar14 = 0;
    bVar5 = false;
    puVar16 = (undefined8 *)0x0;
    do {
      puVar13 = (undefined8 *)(uVar14 * 0x10 + *(long *)(param_3 + 8));
      uVar1 = *(ushort *)((long)puVar13 + 0xe);
      if ((uVar1 & 0x80) != 0) {
        *(ushort *)((long)puVar13 + 0xe) = uVar1 | 0x100;
        local_54 = 0;
        uVar2 = *(ushort *)((long)puVar13 + 0xc);
        if ((((uVar2 == 0) || (*(char *)(param_3 + 0x3f) != '\0')) ||
            (piVar4 = *(int **)(param_3 + 0x50), piVar4 == (int *)0x0)) ||
           ((*piVar4 < (int)(uint)uVar2 || (*(long *)(piVar4 + (long)(int)(uVar2 - 1) * 6 + 2) == 0)
            ))) {
          *(ushort *)((long)puVar13 + 0xe) = uVar1 & 0xfeff;
        }
        else {
          walkExpr(local_78);
          *(ushort *)((long)puVar13 + 0xe) = *(ushort *)((long)puVar13 + 0xe) & 0xfeff;
          if ((local_54 & 0x80) != 0) {
            puVar16 = puVar13;
            goto LAB_00477c04;
          }
        }
        sVar7 = (short)uVar14;
        if ((*(byte *)(param_3 + 0x30) & 0x20) != 0) {
          sVar7 = sqlite3TableColumnToStorage_part_0(param_3,uVar14 & 0xffffffff);
        }
        sqlite3ExprCodeGeneratedColumn(param_1,param_3,puVar13,sVar7 + param_2);
        bVar5 = true;
        *(ushort *)((long)puVar13 + 0xe) = *(ushort *)((long)puVar13 + 0xe) & 0xff7f;
      }
LAB_00477c04:
      uVar10 = (uint)*(short *)(param_3 + 0x36);
      uVar14 = uVar14 + 1;
    } while ((int)uVar14 < (int)uVar10);
    if (puVar16 == (undefined8 *)0x0) goto LAB_00477c3f;
  } while (bVar5);
  if (puVar16 != (undefined8 *)0x0) {
    sqlite3ErrorMsg(param_1,"generated column loop on \"%s\"",*puVar16);
  }
LAB_00477c3f:
  *(undefined4 *)(param_1 + 0x40) = 0;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

