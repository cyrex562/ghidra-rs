
int vdbeSorterMergeTreeBuild(long param_1,undefined8 *param_2,undefined8 param_3)

{
  int *piVar1;
  int iVar2;
  long lVar3;
  int iVar4;
  undefined8 extraout_RDX;
  ulong uVar5;
  ulong extraout_RDX_00;
  uint uVar6;
  long lVar7;
  int iVar8;
  long lVar9;
  int *piVar10;
  int *piVar11;
  int iVar12;
  int iVar13;
  int *piVar14;
  long in_FS_OFFSET;
  undefined1 auVar15 [16];
  undefined8 local_58;
  undefined8 local_50;
  int *local_48;
  long local_40;
  
  piVar11 = (int *)0x0;
  iVar12 = 0;
  lVar7 = param_1 + 0x60;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  piVar14 = piVar11;
  if (*(char *)(param_1 + 0x5b) == '\0') {
LAB_004184a5:
    iVar8 = 0;
  }
  else {
LAB_004182d0:
    lVar9 = (long)*(int *)(lVar7 + 0x38);
    if (0x10 < *(int *)(lVar7 + 0x38)) {
      lVar3 = 0x10;
      iVar8 = 0;
      do {
        iVar4 = iVar8;
        lVar3 = lVar3 * 0x10;
        iVar8 = iVar4 + 1;
      } while (lVar3 < lVar9);
      local_58 = 0;
      auVar15 = vdbeMergeEngineNew(0x10,lVar9,param_3);
      piVar11 = auVar15._0_8_;
      if (piVar11 != (int *)0x0) {
        iVar8 = *(int *)(lVar7 + 0x38);
        if (0 < iVar8) {
          uVar6 = 0;
LAB_00418370:
          iVar8 = iVar8 + uVar6 * -0x10;
          if (0x10 < iVar8) {
            iVar8 = 0x10;
          }
          iVar8 = vdbeMergeEngineLevel0(lVar7,iVar8,&local_58,&local_50);
          if (iVar8 != 0) {
            iVar12 = *piVar11;
            goto joined_r0x004183ad;
          }
          iVar8 = vdbeIncrMergerNew(lVar7,local_50,&local_48);
          piVar10 = piVar11;
          piVar1 = local_48;
          if (iVar4 + 1 != 1) {
            iVar2 = 1;
            iVar13 = 0x10;
            if (1 < iVar4) {
              if ((iVar4 - 1U & 1) != 0) {
                iVar2 = 2;
                iVar13 = 0x100;
                if (iVar4 < 3) goto LAB_0041850c;
              }
              do {
                iVar2 = iVar2 + 2;
                iVar13 = iVar13 << 8;
              } while (iVar2 < iVar4);
            }
LAB_0041850c:
            if (iVar8 == 0) {
              iVar8 = 0;
              do {
                while( true ) {
                  uVar5 = (long)(int)uVar6 % (long)iVar13 & 0xffffffff;
                  lVar9 = (ulong)((int)uVar6 / iVar13 & 0xf) * 0x50 + *(long *)(piVar10 + 6);
                  iVar13 = iVar13 >> 4;
                  if (*(long *)(lVar9 + 0x48) == 0) break;
                  iVar8 = iVar8 + 1;
                  piVar10 = *(int **)(*(long *)(lVar9 + 0x48) + 8);
                  if (iVar4 <= iVar8) goto LAB_00418678;
                }
                lVar3 = vdbeMergeEngineNew(0x10,piVar10,uVar5);
                piVar1 = local_48;
                if ((lVar3 == 0) ||
                   (iVar2 = vdbeIncrMergerNew(lVar7,lVar3,lVar9 + 0x48), piVar1 = local_48,
                   iVar2 != 0)) goto joined_r0x004185ab;
                iVar8 = iVar8 + 1;
                piVar10 = *(int **)(*(long *)(lVar9 + 0x48) + 8);
                uVar5 = extraout_RDX_00;
              } while (iVar8 < iVar4);
LAB_00418678:
              goto LAB_00418616;
            }
joined_r0x004185ab:
            if (piVar1 != (int *)0x0) {
              piVar10 = *(int **)(piVar1 + 2);
              if ((piVar10 != (int *)0x0) && (0 < *piVar10)) {
                lVar7 = 0;
                do {
                  lVar9 = lVar7 + 1;
                  vdbePmaReaderClear(lVar7 * 0x50 + *(long *)(piVar10 + 6));
                  lVar7 = lVar9;
                } while ((int)lVar9 < *piVar10);
              }
              sqlite3_free(piVar10);
              sqlite3_free(piVar1);
            }
            iVar8 = 7;
            local_48 = piVar11;
            goto LAB_004185ef;
          }
          if (iVar8 != 0) goto joined_r0x004185ab;
          uVar5 = 0;
LAB_00418616:
          auVar15._8_8_ = uVar5;
          auVar15._0_8_ = piVar11;
          iVar8 = *(int *)(lVar7 + 0x38);
          *(int **)((ulong)(uVar6 & 0xf) * 0x50 + *(long *)(piVar10 + 6) + 0x48) = local_48;
          if ((int)(uVar6 * 0x10 + 0x10) < iVar8) goto code_r0x00418639;
        }
        goto LAB_00418488;
      }
      iVar8 = 7;
LAB_00418645:
      sqlite3_free(0);
      goto LAB_004183ec;
    }
    local_58 = 0;
    iVar8 = vdbeMergeEngineLevel0(lVar7,lVar9,&local_58);
    auVar15._8_8_ = extraout_RDX;
    auVar15._0_8_ = local_48;
    if (iVar8 == 0) {
LAB_00418488:
      param_3 = auVar15._8_8_;
      piVar11 = auVar15._0_8_;
      iVar12 = iVar12 + 1;
      lVar7 = lVar7 + 0x68;
      piVar14 = piVar11;
      if ((int)(uint)*(byte *)(param_1 + 0x5b) <= iVar12) goto LAB_004184a5;
      goto LAB_004182d0;
    }
    if (local_48 == (int *)0x0) goto LAB_00418645;
LAB_004185ef:
    iVar12 = *local_48;
    piVar11 = local_48;
joined_r0x004183ad:
    if (0 < iVar12) {
      lVar7 = 0;
      do {
        lVar9 = lVar7 + 1;
        vdbePmaReaderClear(lVar7 * 0x50 + *(long *)(piVar11 + 6));
        lVar7 = lVar9;
      } while ((int)lVar9 < *piVar11);
    }
    sqlite3_free(piVar11);
LAB_004183ec:
    if ((piVar14 != (int *)0x0) && (0 < *piVar14)) {
      lVar7 = 0;
      do {
        lVar9 = lVar7 + 1;
        vdbePmaReaderClear(lVar7 * 0x50 + *(long *)(piVar14 + 6));
        lVar7 = lVar9;
      } while ((int)lVar9 < *piVar14);
    }
    piVar11 = (int *)0x0;
    sqlite3_free(piVar14);
  }
  *param_2 = piVar11;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar8;
code_r0x00418639:
  uVar6 = uVar6 + 1;
  goto LAB_00418370;
}

