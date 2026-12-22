
undefined8 sqlite3_db_status(long param_1,int param_2,uint *param_3,undefined4 *param_4,int param_5)

{
  int *piVar1;
  ushort uVar2;
  ulong *puVar3;
  long lVar4;
  long *plVar5;
  undefined8 *puVar6;
  int iVar7;
  int iVar8;
  undefined8 uVar9;
  long lVar10;
  long lVar11;
  long *plVar12;
  int iVar13;
  long *plVar14;
  ulong extraout_RDX;
  ulong uVar15;
  uint uVar16;
  long in_FS_OFFSET;
  uint local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  switch(param_2) {
  case 0:
    lVar10 = param_1;
    uVar16 = sqlite3LookasideUsed(param_1,param_4);
    *param_3 = uVar16;
    if (param_5 != 0) {
      plVar14 = *(long **)(lVar10 + 0x1c0);
      if (plVar14 != (long *)0x0) {
        plVar5 = plVar14;
        do {
          plVar12 = plVar5;
          plVar5 = (long *)*plVar12;
        } while (plVar5 != (long *)0x0);
        *plVar12 = *(long *)(param_1 + 0x1b8);
        *(long **)(param_1 + 0x1b8) = plVar14;
        *(undefined8 *)(param_1 + 0x1c0) = 0;
      }
      plVar14 = *(long **)(param_1 + 0x1d0);
      if (plVar14 != (long *)0x0) {
        plVar5 = plVar14;
        do {
          plVar12 = plVar5;
          plVar5 = (long *)*plVar12;
        } while (plVar5 != (long *)0x0);
        *plVar12 = *(long *)(param_1 + 0x1c8);
        *(long **)(param_1 + 0x1c8) = plVar14;
        *(undefined8 *)(param_1 + 0x1d0) = 0;
      }
    }
    break;
  case 1:
  case 0xb:
    iVar13 = *(int *)(param_1 + 0x28);
    uVar16 = 0;
    if (0 < iVar13) {
      lVar10 = *(long *)(param_1 + 0x20);
      lVar11 = lVar10;
      do {
        puVar3 = *(ulong **)(lVar11 + 8);
        uVar15 = 0;
        if (puVar3 != (ulong *)0x0) {
          uVar15 = *puVar3;
          *(ulong *)(puVar3[1] + 8) = uVar15;
        }
        lVar11 = lVar11 + 0x20;
      } while ((long)iVar13 * 0x20 + lVar10 != lVar11);
      lVar11 = 0;
      uVar16 = 0;
      while( true ) {
        lVar10 = *(long *)(lVar10 + 8 + lVar11 * 0x20);
        if (lVar10 != 0) {
          lVar4 = **(long **)(lVar10 + 8);
          uVar2 = *(ushort *)(lVar4 + 0xb0);
          iVar13 = *(int *)(lVar4 + 0xc0);
          iVar7 = (*DAT_004d9238)(*(undefined8 *)(*(long *)(lVar4 + 0x118) + 0x40),uVar16,uVar15);
          iVar8 = (*DAT_004d9198)(lVar4);
          iVar13 = iVar8 + ((uint)uVar2 + iVar13 + 0x70) * iVar7 + *(int *)(lVar4 + 0xc0);
          uVar15 = extraout_RDX;
          if (param_2 == 0xb) {
            iVar7 = *(int *)(*(long *)(lVar10 + 8) + 0x68);
            lVar10 = (long)iVar13;
            iVar13 = iVar13 / iVar7;
            uVar15 = lVar10 % (long)iVar7 & 0xffffffff;
          }
          uVar16 = uVar16 + iVar13;
        }
        lVar11 = lVar11 + 1;
        if (*(int *)(param_1 + 0x28) <= (int)lVar11) break;
        lVar10 = *(long *)(param_1 + 0x20);
      }
    }
    *param_3 = uVar16;
    *param_4 = 0;
    break;
  case 2:
    iVar13 = *(int *)(param_1 + 0x28);
    local_44 = 0;
    if (0 < iVar13) {
      lVar10 = *(long *)(param_1 + 0x20);
      lVar11 = lVar10;
      do {
        puVar6 = *(undefined8 **)(lVar11 + 8);
        if (puVar6 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar6[1] + 8) = *puVar6;
        }
        lVar11 = lVar11 + 0x20;
      } while ((long)iVar13 * 0x20 + lVar10 != lVar11);
      lVar11 = 0;
      *(uint **)(param_1 + 0x2f8) = &local_44;
      do {
        lVar10 = *(long *)(lVar10 + 0x18 + lVar11 * 0x20);
        if (lVar10 != 0) {
          iVar13 = (*DAT_004d91a0)(0x20);
          local_44 = (*(int *)(lVar10 + 0x3c) + *(int *)(lVar10 + 0xc) + *(int *)(lVar10 + 0x24) +
                     *(int *)(lVar10 + 0x54)) * iVar13 + local_44;
          if (*(long *)(lVar10 + 0x18) != 0) {
            iVar13 = (*DAT_004d9198)();
            local_44 = iVar13 + local_44;
          }
          if (*(long *)(lVar10 + 0x48) != 0) {
            iVar13 = (*DAT_004d9198)();
            local_44 = iVar13 + local_44;
          }
          if (*(long *)(lVar10 + 0x30) != 0) {
            iVar13 = (*DAT_004d9198)();
            local_44 = iVar13 + local_44;
          }
          if (*(long *)(lVar10 + 0x60) != 0) {
            iVar13 = (*DAT_004d9198)();
            local_44 = iVar13 + local_44;
          }
          for (puVar6 = *(undefined8 **)(lVar10 + 0x40); puVar6 != (undefined8 *)0x0;
              puVar6 = (undefined8 *)*puVar6) {
            if ((puVar6[2] != 0) && (*(char *)(puVar6[2] + 0x12) == '\0')) {
              sqlite3DeleteTrigger_part_0(param_1);
            }
          }
          for (puVar6 = *(undefined8 **)(lVar10 + 0x10); puVar6 != (undefined8 *)0x0;
              puVar6 = (undefined8 *)*puVar6) {
            if (puVar6[2] != 0) {
              if (*(long *)(param_1 + 0x2f8) == 0) {
                piVar1 = (int *)(puVar6[2] + 0x2c);
                *piVar1 = *piVar1 + -1;
                if (*piVar1 != 0) goto LAB_00424828;
              }
              deleteTable(param_1);
            }
LAB_00424828:
          }
        }
        lVar11 = lVar11 + 1;
        if (*(int *)(param_1 + 0x28) <= (int)lVar11) goto LAB_004245d3;
        lVar10 = *(long *)(param_1 + 0x20);
      } while( true );
    }
LAB_0042486b:
    local_44 = 0;
    goto LAB_004245d3;
  case 3:
    lVar10 = *(long *)(param_1 + 8);
    local_44 = 0;
    *(uint **)(param_1 + 0x2f8) = &local_44;
    if (lVar10 == 0) goto LAB_0042486b;
    do {
      sqlite3VdbeClearObject(param_1,lVar10);
      sqlite3DbFreeNN(param_1,lVar10);
      lVar10 = *(long *)(lVar10 + 0x10);
    } while (lVar10 != 0);
LAB_004245d3:
    *(undefined8 *)(param_1 + 0x2f8) = 0;
    *param_4 = 0;
    *param_3 = local_44;
    break;
  case 4:
  case 5:
  case 6:
    *param_3 = 0;
    lVar10 = (long)(param_2 + -4) + 0x68;
    *param_4 = *(undefined4 *)(param_1 + 8 + lVar10 * 4);
    if (param_5 != 0) {
      *(undefined4 *)(param_1 + 8 + lVar10 * 4) = 0;
    }
    break;
  case 10:
    *param_4 = 0;
    uVar16 = 1;
    if (*(long *)(param_1 + 0x2f0) < 1) {
      uVar16 = (uint)(0 < *(long *)(param_1 + 0x2e8));
    }
    *param_3 = uVar16;
    break;
  case 0xc:
    param_2 = 10;
  case 7:
  case 8:
  case 9:
    if (*(int *)(param_1 + 0x28) < 1) {
      uVar16 = 0;
    }
    else {
      uVar16 = 0;
      iVar13 = 0;
      plVar14 = (long *)(*(long *)(param_1 + 0x20) + 8);
      lVar10 = (long)(param_2 + -7) + 0x3c;
      do {
        if (*plVar14 != 0) {
          lVar11 = **(long **)(*plVar14 + 8);
          uVar16 = uVar16 + *(int *)(lVar11 + lVar10 * 4);
          if (param_5 != 0) {
            *(undefined4 *)(lVar11 + lVar10 * 4) = 0;
          }
        }
        iVar13 = iVar13 + 1;
        plVar14 = plVar14 + 4;
      } while (iVar13 < *(int *)(param_1 + 0x28));
    }
    *param_4 = 0;
    *param_3 = uVar16;
    break;
  default:
    uVar9 = FUN_0042443b();
    return uVar9;
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}

