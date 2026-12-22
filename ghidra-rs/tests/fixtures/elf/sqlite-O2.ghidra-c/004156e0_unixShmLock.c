
undefined8 unixShmLock(long param_1,uint param_2,int param_3,byte param_4)

{
  long lVar1;
  long lVar2;
  int *piVar3;
  long *plVar4;
  long lVar5;
  ushort uVar6;
  int iVar7;
  undefined8 uVar8;
  byte bVar9;
  long lVar10;
  long lVar11;
  byte bVar12;
  int iVar13;
  ushort uVar14;
  uint uVar15;
  long in_FS_OFFSET;
  undefined1 auVar16 [16];
  uint uVar17;
  undefined4 local_58 [2];
  long local_50;
  long local_48;
  long local_30;
  
  lVar11 = (long)param_3;
  iVar13 = param_2 + param_3;
  plVar4 = *(long **)(param_1 + 0x40);
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  lVar5 = *plVar4;
  lVar1 = lVar5 + 0x40;
  uVar15 = (1 << ((byte)iVar13 & 0x1f)) - (1 << ((byte)param_2 & 0x1f));
  bVar12 = param_4 & 1;
  uVar14 = (ushort)uVar15;
  if (bVar12 == 0) {
    if ((param_4 & 4) == 0) {
      if ((int)param_2 < iVar13) {
        lVar11 = (long)(int)param_2;
        do {
          if (((*(ushort *)((long)plVar4 + 0x14) >> ((uint)lVar11 & 0x1f) & 1) == 0) &&
             (*(int *)(lVar5 + 0x40 + lVar11 * 4) != 0)) goto LAB_00415998;
          lVar11 = lVar11 + 1;
        } while ((int)lVar11 < iVar13);
      }
      iVar7 = *(int *)(*(long *)(*(long *)(param_1 + 0x10) + 0x38) + 0x18);
      if (-1 < iVar7) {
        local_50 = (long)(int)(param_2 + 0x78);
        local_48 = (long)param_3;
        local_58[0] = 1;
        iVar7 = (*(code *)PTR_fcntl64_004db2b0)(iVar7,6,local_58);
        if (iVar7 == -1) goto LAB_00415998;
      }
      *(ushort *)((long)plVar4 + 0x14) = *(ushort *)((long)plVar4 + 0x14) | uVar14;
      if ((int)param_2 < iVar13) {
        memset((void *)(lVar1 + (long)(int)param_2 * 4),0xff,(ulong)(param_3 - 1) * 4 + 4);
      }
    }
    else {
      uVar6 = *(ushort *)((long)plVar4 + 0x12);
      if ((uVar6 & uVar14) == 0) {
        piVar3 = (int *)(lVar1 + (long)(int)param_2 * 4);
        iVar13 = *piVar3;
        if (iVar13 < 0) {
LAB_00415998:
          uVar8 = 5;
          goto LAB_004157ca;
        }
        if (iVar13 == 0) {
          iVar7 = *(int *)(*(long *)(*(long *)(param_1 + 0x10) + 0x38) + 0x18);
          if (-1 < iVar7) {
            local_50 = (long)(int)(param_2 + 0x78);
            local_58[0] = 0;
            local_48 = lVar11;
            iVar13 = (*(code *)PTR_fcntl64_004db2b0)(iVar7,6,local_58);
            if (iVar13 == -1) goto LAB_00415998;
            uVar6 = *(ushort *)((long)plVar4 + 0x12);
            iVar13 = *piVar3;
          }
        }
        *(ushort *)((long)plVar4 + 0x12) = uVar6 | uVar14;
        *piVar3 = iVar13 + 1;
      }
    }
  }
  else {
    if (((*(ushort *)((long)plVar4 + 0x14) | *(ushort *)((long)plVar4 + 0x12)) & uVar14) == 0)
    goto LAB_004157c8;
    if ((int)param_2 < iVar13) {
      uVar17 = *(uint *)((long)plVar4 + 0x12);
      lVar10 = (long)(int)param_2;
      do {
        bVar9 = (byte)lVar10;
        lVar2 = lVar10 * 4;
        lVar10 = lVar10 + 1;
        bVar12 = bVar12 & *(int *)(lVar5 + 0x40 + lVar2) <=
                          (int)((int)(uVar17 & 0xffff) >> (bVar9 & 0x1f) & 1U);
      } while ((int)lVar10 < iVar13);
      if (bVar12 != 0) goto LAB_00415908;
      if (((uVar17 & 0xffff) >> (param_2 & 0x1f) & 1) != 0) {
        piVar3 = (int *)(lVar1 + (long)(int)param_2 * 4);
        *piVar3 = *piVar3 + -1;
      }
    }
    else {
LAB_00415908:
      iVar13 = *(int *)(*(long *)(*(long *)(param_1 + 0x10) + 0x38) + 0x18);
      if (-1 < iVar13) {
        local_50 = (long)(int)(param_2 + 0x78);
        local_58[0] = 2;
        local_48 = lVar11;
        iVar13 = (*(code *)PTR_fcntl64_004db2b0)(iVar13,6,local_58);
        if (iVar13 == -1) goto LAB_00415998;
      }
      memset((void *)(lVar1 + (long)(int)param_2 * 4),0,lVar11 * 4);
      uVar17 = *(uint *)((long)plVar4 + 0x12);
    }
    auVar16 = ZEXT416(~uVar15);
    auVar16 = pshuflw(auVar16,auVar16,0);
    *(uint *)((long)plVar4 + 0x12) = auVar16._0_4_ & uVar17;
  }
LAB_004157c8:
  uVar8 = 0;
LAB_004157ca:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar8;
}

