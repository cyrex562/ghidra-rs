
ulong vdbeMergeEngineStep(int *param_1,uint *param_2)

{
  long lVar1;
  int iVar2;
  ulong uVar3;
  long lVar4;
  long lVar5;
  uint uVar6;
  uint uVar7;
  ulong uVar8;
  long in_FS_OFFSET;
  undefined4 local_44;
  long local_40;
  
  lVar1 = *(long *)(param_1 + 2);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar6 = *(uint *)(*(long *)(param_1 + 4) + 4);
  uVar3 = vdbePmaReaderNext((long)(int)uVar6 * 0x50 + *(long *)(param_1 + 6));
  if ((int)uVar3 == 0) {
    lVar4 = *(long *)(param_1 + 6);
    local_44 = 0;
    if ((int)(*param_1 + uVar6) < 2) {
      lVar5 = *(long *)(param_1 + 4);
    }
    else {
      uVar8 = (ulong)(uVar6 & 0xfffe) * 0x50 + lVar4;
      uVar3 = (long)(int)(uVar6 | 1) * 0x50 + lVar4;
      uVar6 = (int)(*param_1 + uVar6) >> 1;
      do {
        while (uVar7 = (int)uVar6 >> 1, *(long *)(uVar8 + 0x18) == 0) {
LAB_00411bee:
          lVar5 = *(long *)(param_1 + 4);
          *(int *)(lVar5 + (long)(int)uVar6 * 4) = (int)((long)(uVar3 - lVar4) >> 4) * -0x33333333;
          uVar8 = (long)*(int *)(lVar5 + (long)(int)(uVar6 ^ 1) * 4) * 0x50 + lVar4;
          uVar6 = uVar7;
          if (uVar7 == 0) goto LAB_00411c20;
        }
        if (*(long *)(uVar3 + 0x18) != 0) {
          iVar2 = (**(code **)(lVar1 + 0x40))
                            (lVar1,&local_44,*(undefined8 *)(uVar8 + 0x28),
                             *(undefined4 *)(uVar8 + 0x14),*(undefined8 *)(uVar3 + 0x28),
                             *(undefined4 *)(uVar3 + 0x14));
          if ((-1 < iVar2) && ((iVar2 != 0 || (uVar3 <= uVar8)))) {
            if (*(long *)(uVar8 + 0x18) != 0) {
              local_44 = 0;
            }
            lVar4 = *(long *)(param_1 + 6);
            goto LAB_00411bee;
          }
          lVar4 = *(long *)(param_1 + 6);
        }
        lVar5 = *(long *)(param_1 + 4);
        *(int *)(lVar5 + (long)(int)uVar6 * 4) = (int)((long)(uVar8 - lVar4) >> 4) * -0x33333333;
        local_44 = 0;
        uVar3 = (long)*(int *)(lVar5 + (long)(int)(uVar6 ^ 1) * 4) * 0x50 + lVar4;
        uVar6 = uVar7;
      } while (uVar7 != 0);
    }
LAB_00411c20:
    *param_2 = (uint)(*(long *)(lVar4 + 0x18 + (long)*(int *)(lVar5 + 4) * 0x50) == 0);
    uVar3 = (ulong)*(byte *)(*(long *)(lVar1 + 0x18) + 0x13);
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

