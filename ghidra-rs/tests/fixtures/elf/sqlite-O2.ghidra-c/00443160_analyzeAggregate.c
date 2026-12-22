
undefined4 analyzeAggregate(long param_1,char *param_2)

{
  undefined1 uVar1;
  short sVar2;
  long *plVar3;
  long *plVar4;
  long lVar5;
  int *piVar6;
  char *pcVar7;
  int iVar8;
  long lVar9;
  long lVar10;
  int *piVar11;
  undefined8 uVar12;
  int iVar13;
  undefined4 uVar14;
  int iVar15;
  undefined8 *puVar16;
  long in_FS_OFFSET;
  int local_34;
  long local_30;
  
  plVar3 = *(long **)(param_1 + 0x28);
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  plVar4 = (long *)*plVar3;
  lVar5 = plVar3[2];
  if (*param_2 == -0x59) {
    if ((*(uint *)(plVar3 + 5) & 0x20000) != 0) {
      uVar14 = 0;
      goto LAB_0044319e;
    }
    uVar14 = 0;
    if (*(uint *)(param_1 + 0x20) != (uint)(byte)param_2[2]) goto LAB_0044319e;
    puVar16 = *(undefined8 **)(lVar5 + 0x30);
    if (0 < *(int *)(lVar5 + 0x38)) {
      iVar15 = 0;
      do {
        pcVar7 = (char *)*puVar16;
        if (pcVar7 == param_2) {
LAB_004432e8:
          if (iVar15 < *(int *)(lVar5 + 0x38)) goto LAB_004432f4;
          break;
        }
        if (pcVar7 != (char *)0x0) {
          iVar13 = sqlite3ExprCompare_part_0(0,pcVar7,param_2,0xffffffff);
          if (iVar13 == 0) goto LAB_004432e8;
        }
        iVar15 = iVar15 + 1;
        puVar16 = puVar16 + 4;
      } while (iVar15 < *(int *)(lVar5 + 0x38));
      puVar16 = *(undefined8 **)(lVar5 + 0x30);
    }
    uVar1 = *(undefined1 *)(*plVar4 + 0x60);
    lVar10 = sqlite3ArrayAllocate(*plVar4,puVar16,0x20,lVar5 + 0x38,&local_34);
    *(long *)(lVar5 + 0x30) = lVar10;
    iVar15 = local_34;
    if (-1 < local_34) {
      puVar16 = (undefined8 *)(lVar10 + (long)local_34 * 0x20);
      lVar10 = plVar4[7];
      *puVar16 = param_2;
      iVar13 = (int)lVar10 + 1;
      *(int *)(plVar4 + 7) = iVar13;
      *(int *)(puVar16 + 2) = iVar13;
      uVar14 = 0;
      if (*(undefined4 **)(param_2 + 0x20) != (undefined4 *)0x0) {
        uVar14 = **(undefined4 **)(param_2 + 0x20);
      }
      uVar12 = sqlite3FindFunction(*plVar4,*(undefined8 *)(param_2 + 8),uVar14,uVar1,0);
      puVar16[1] = uVar12;
      if ((param_2[4] & 2U) == 0) {
        *(undefined4 *)((long)puVar16 + 0x14) = 0xffffffff;
      }
      else {
        iVar13 = *(int *)((long)plVar4 + 0x34);
        *(int *)((long)plVar4 + 0x34) = iVar13 + 1;
        *(int *)((long)puVar16 + 0x14) = iVar13;
      }
    }
LAB_004432f4:
    *(short *)(param_2 + 0x32) = (short)iVar15;
    *(long *)(param_2 + 0x38) = lVar5;
  }
  else {
    uVar14 = 0;
    if ((*param_2 + 0x5aU & 0xfd) != 0) goto LAB_0044319e;
    piVar6 = (int *)plVar3[1];
    if ((piVar6 != (int *)0x0) && (0 < *piVar6)) {
      piVar11 = piVar6 + 2;
      do {
        if (*(int *)(param_2 + 0x2c) == piVar11[0x10]) {
          iVar15 = *(int *)(lVar5 + 0x28);
          lVar10 = *(long *)(lVar5 + 0x20);
          if (iVar15 < 1) goto LAB_00443310;
          iVar13 = 0;
          lVar9 = lVar10;
          goto LAB_0044322c;
        }
        piVar11 = piVar11 + 0x1c;
      } while (piVar11 != piVar6 + (long)*piVar6 * 0x1c + 2);
    }
  }
  goto LAB_00443252;
  while( true ) {
    lVar9 = lVar9 + 0x20;
    iVar13 = iVar13 + 1;
    if (lVar9 == (long)iVar15 * 0x20 + lVar10) break;
LAB_0044322c:
    if ((*(int *)(param_2 + 0x2c) == *(int *)(lVar9 + 0x10)) &&
       (*(short *)(lVar9 + 0x18) == *(short *)(param_2 + 0x30))) break;
  }
  if (iVar15 <= iVar13) {
LAB_00443310:
    lVar10 = sqlite3ArrayAllocate(*plVar4,lVar10,0x20,lVar5 + 0x28,&local_34);
    *(long *)(lVar5 + 0x20) = lVar10;
    iVar13 = local_34;
    if (-1 < local_34) {
      iVar15 = *(int *)(param_2 + 0x2c);
      sVar2 = *(short *)(param_2 + 0x30);
      puVar16 = (undefined8 *)(lVar10 + (long)local_34 * 0x20);
      uVar12 = *(undefined8 *)(param_2 + 0x40);
      *(int *)(puVar16 + 2) = iVar15;
      *puVar16 = uVar12;
      lVar10 = plVar4[7];
      *(short *)(puVar16 + 3) = sVar2;
      iVar8 = (int)lVar10 + 1;
      *(int *)(plVar4 + 7) = iVar8;
      *(int *)((long)puVar16 + 0x14) = iVar8;
      piVar6 = *(int **)(lVar5 + 0x18);
      puVar16[1] = param_2;
      if ((piVar6 != (int *)0x0) && (0 < *piVar6)) {
        piVar11 = piVar6 + 2;
        iVar8 = 0;
        do {
          pcVar7 = *(char **)piVar11;
          if (((*pcVar7 == -0x5a) && (iVar15 == *(int *)(pcVar7 + 0x2c))) &&
             (sVar2 == *(short *)(pcVar7 + 0x30))) {
            *(short *)((long)puVar16 + 0x1a) = (short)iVar8;
            if (-1 < (short)iVar8) goto LAB_00443245;
            break;
          }
          iVar8 = iVar8 + 1;
          piVar11 = piVar11 + 6;
        } while (*piVar6 != iVar8);
      }
      iVar15 = *(int *)(lVar5 + 0xc);
      *(int *)(lVar5 + 0xc) = iVar15 + 1;
      *(short *)((long)puVar16 + 0x1a) = (short)iVar15;
    }
  }
LAB_00443245:
  *(long *)(param_2 + 0x38) = lVar5;
  *param_2 = -0x58;
  *(short *)(param_2 + 0x32) = (short)iVar13;
LAB_00443252:
  uVar14 = 1;
LAB_0044319e:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar14;
}

