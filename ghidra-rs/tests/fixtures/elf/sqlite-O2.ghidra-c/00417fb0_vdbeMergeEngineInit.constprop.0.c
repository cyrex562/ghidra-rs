
ulong vdbeMergeEngineInit_constprop_0(long param_1,int *param_2)

{
  long *plVar1;
  undefined8 uVar2;
  long lVar3;
  int iVar4;
  ulong uVar5;
  long lVar6;
  long lVar7;
  int iVar8;
  long lVar9;
  int iVar10;
  long lVar11;
  int iVar12;
  long lVar13;
  long in_FS_OFFSET;
  undefined4 local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  iVar10 = *param_2;
  *(long *)(param_2 + 2) = param_1;
  if (0 < iVar10) {
    lVar11 = 0;
    do {
      lVar7 = *(long *)(param_2 + 6);
      plVar1 = *(long **)(lVar7 + lVar11 + 0x48);
      if (plVar1 != (long *)0x0) {
        lVar9 = *plVar1;
        uVar2 = *(undefined8 *)(*(long *)(lVar9 + 0x10) + 0x20);
        uVar5 = vdbeMergeEngineInit_constprop_0(lVar9,plVar1[1]);
        if ((int)uVar5 != 0) goto LAB_00418021;
        lVar6 = *(long *)(lVar9 + 0x58);
        lVar3 = plVar1[3];
        lVar13 = *(long *)(lVar9 + 0x60);
        if (lVar6 == 0) {
          uVar5 = vdbeSorterOpenTempFile(uVar2,lVar13,lVar9 + 0x58);
          *(undefined8 *)(lVar9 + 0x60) = 0;
          if ((int)uVar5 != 0) goto LAB_00418021;
          lVar6 = *(long *)(lVar9 + 0x58);
          lVar13 = 0;
        }
        plVar1[7] = lVar6;
        plVar1[2] = lVar13;
        *(long *)(lVar9 + 0x60) = (int)lVar3 + lVar13;
        uVar5 = vdbePmaReaderNext(lVar7 + lVar11);
        if ((int)uVar5 != 0) goto LAB_00418021;
      }
      lVar11 = lVar11 + 0x50;
    } while (lVar11 != (long)iVar10 * 0x50);
    iVar8 = *param_2;
    iVar10 = iVar8 + -1;
    if (0 < iVar10) {
      lVar11 = (long)iVar8 * 4;
      do {
        lVar11 = lVar11 + -4;
        if (iVar10 < iVar8 / 2) {
          iVar12 = *(int *)(*(long *)(param_2 + 4) + (ulong)(uint)(iVar10 * 2) * 4);
          iVar8 = *(int *)(*(long *)(param_2 + 4) + 4 + (ulong)(uint)(iVar10 * 2) * 4);
        }
        else {
          iVar12 = (iVar10 - iVar8 / 2) * 2;
          iVar8 = iVar12 + 1;
        }
        lVar7 = (long)iVar12 * 0x50 + *(long *)(param_2 + 6);
        if (*(long *)(lVar7 + 0x18) == 0) {
LAB_00418104:
          *(int *)(*(long *)(param_2 + 4) + lVar11) = iVar8;
        }
        else {
          lVar9 = *(long *)(param_2 + 6) + (long)iVar8 * 0x50;
          if (*(long *)(lVar9 + 0x18) != 0) {
            local_44 = 0;
            iVar4 = (**(code **)(*(long *)(param_2 + 2) + 0x40))
                              (*(long *)(param_2 + 2),&local_44,*(undefined8 *)(lVar7 + 0x28),
                               *(undefined4 *)(lVar7 + 0x14),*(undefined8 *)(lVar9 + 0x28),
                               *(undefined4 *)(lVar9 + 0x14));
            if (iVar4 < 1) {
              iVar8 = iVar12;
            }
            goto LAB_00418104;
          }
          *(int *)(*(long *)(param_2 + 4) + lVar11) = iVar12;
        }
        if (iVar10 == 1) break;
        iVar10 = iVar10 + -1;
        iVar8 = *param_2;
      } while( true );
    }
  }
  uVar5 = (ulong)*(byte *)(*(long *)(param_1 + 0x18) + 0x13);
LAB_00418021:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5;
}

