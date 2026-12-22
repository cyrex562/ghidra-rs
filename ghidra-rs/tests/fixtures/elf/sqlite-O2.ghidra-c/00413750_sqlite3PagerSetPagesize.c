
int sqlite3PagerSetPagesize(long param_1,uint *param_2,uint param_3)

{
  uint uVar1;
  long lVar2;
  uint uVar3;
  int iVar4;
  long lVar5;
  ulong uVar6;
  long in_FS_OFFSET;
  long local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  uVar3 = (uint)*(undefined8 *)(param_1 + 0xc0);
  if ((((*(char *)(param_1 + 0x13) == '\0') || (*(int *)(param_1 + 0x20) == 0)) &&
      (*(int *)(*(long *)(param_1 + 0x118) + 0x18) == 0)) && (uVar1 = *param_2, uVar1 != 0)) {
    if (uVar1 != uVar3) {
      local_18 = 0;
      if (*(char *)(param_1 + 0x15) == '\0') {
LAB_00413830:
        lVar5 = pcache1Alloc(uVar1 + 8);
        if (lVar5 != 0) {
          uVar6 = (ulong)uVar1;
          *(undefined8 *)(lVar5 + uVar6) = 0;
          lVar2 = *(long *)(param_1 + 0x70);
          *(int *)(param_1 + 0x84) = *(int *)(param_1 + 0x84) + 1;
          for (; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x40)) {
            *(undefined4 *)(lVar2 + 0x18) = 1;
          }
          sqlite3PcacheTruncate(*(undefined8 *)(param_1 + 0x118),0);
          iVar4 = sqlite3PcacheSetPageSize(*(undefined8 *)(param_1 + 0x118),uVar1);
          if (iVar4 == 0) {
            pcache1Free(*(undefined8 *)(param_1 + 0x110));
            *(long *)(param_1 + 0x110) = lVar5;
            *(ulong *)(param_1 + 0xc0) = uVar6;
            *(int *)(param_1 + 0x20) = (int)((long)(local_18 + -1 + uVar6) / (long)uVar6);
            *param_2 = uVar1;
            goto LAB_00413782;
          }
        }
        iVar4 = 7;
      }
      else {
        lVar5 = **(long **)(param_1 + 0x48);
        if (lVar5 == 0) goto LAB_00413830;
        iVar4 = (**(code **)(lVar5 + 0x30))(*(long **)(param_1 + 0x48),&local_18);
        lVar5 = 0;
        if (iVar4 == 0) goto LAB_00413830;
      }
      pcache1Free(lVar5);
      *param_2 = (uint)*(undefined8 *)(param_1 + 0xc0);
      goto LAB_0041379d;
    }
  }
  else {
    *param_2 = uVar3;
  }
LAB_00413782:
  if ((int)param_3 < 0) {
    param_3 = (uint)*(ushort *)(param_1 + 0xb2);
  }
  *(short *)(param_1 + 0xb2) = (short)param_3;
  pagerFixMaplimit(param_1);
  iVar4 = 0;
LAB_0041379d:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4;
}

