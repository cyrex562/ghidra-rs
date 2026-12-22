
undefined4 unixLock(long param_1,int param_2)

{
  byte bVar1;
  byte bVar2;
  undefined2 uVar3;
  undefined4 uVar4;
  long lVar5;
  undefined8 uVar6;
  int iVar7;
  uint *puVar8;
  long lVar9;
  uint uVar10;
  undefined4 uVar11;
  long in_FS_OFFSET;
  uint local_58 [2];
  long local_50;
  undefined8 local_48;
  long local_30;
  
  bVar1 = *(byte *)(param_1 + 0x1c);
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 <= (int)(uint)bVar1) {
LAB_004144b6:
    uVar11 = 0;
    goto LAB_004144b9;
  }
  lVar5 = *(long *)(param_1 + 0x10);
  bVar2 = *(byte *)(lVar5 + 0x20);
  if (bVar1 == bVar2) {
    if (param_2 == 1) goto LAB_004143a5;
    local_48 = 1;
    local_58[0] = local_58[0] & 0xffff;
    if (param_2 == 4) {
      if (bVar1 < 3) {
        local_58[0] = 1;
        local_50 = (long)sqlite3PendingByte;
        iVar7 = unixFileLock_isra_0(lVar5,*(undefined4 *)(param_1 + 0x18),
                                    *(undefined2 *)(param_1 + 0x1e),local_58);
        if (iVar7 != 0) goto LAB_004143e9;
      }
      uVar11 = 5;
      if (*(int *)(lVar5 + 0x18) < 2) {
        lVar9 = *(long *)(param_1 + 0x10);
        local_58[0] = CONCAT22(local_58[0]._2_2_,1);
        goto LAB_0041451c;
      }
    }
    else {
      local_58[0] = 1;
      lVar9 = lVar5;
      if (param_2 == 2) {
        local_48 = 1;
        iVar7 = sqlite3PendingByte + 1;
      }
      else {
LAB_0041451c:
        local_48 = 0x1fe;
        iVar7 = sqlite3PendingByte + 2;
      }
      local_50 = (long)iVar7;
      iVar7 = unixFileLock_isra_0(lVar9,*(undefined4 *)(param_1 + 0x18),
                                  *(undefined2 *)(param_1 + 0x1e),local_58);
      if (iVar7 == 0) {
LAB_004144ad:
        *(char *)(param_1 + 0x1c) = (char)param_2;
        *(char *)(lVar5 + 0x20) = (char)param_2;
        goto LAB_004144b6;
      }
      puVar8 = (uint *)__errno_location();
      uVar10 = *puVar8;
      if ((int)uVar10 < 0x26) {
        if ((int)uVar10 < 1) {
LAB_0041473f:
          uVar11 = 0xf0a;
        }
        else {
          uVar11 = 5;
          if ((0x2000012810U >> ((ulong)uVar10 & 0x3f) & 1) != 0) goto LAB_00414592;
          uVar11 = 3;
          if (uVar10 != 1) {
            uVar11 = 0xf0a;
          }
        }
        *(uint *)(param_1 + 0x20) = uVar10;
      }
      else {
        uVar11 = 5;
        if (uVar10 != 0x6e) goto LAB_0041473f;
      }
LAB_00414592:
      if (param_2 != 4) goto LAB_004144b9;
    }
    *(undefined1 *)(param_1 + 0x1c) = 3;
    *(undefined1 *)(lVar5 + 0x20) = 3;
    goto LAB_004144b9;
  }
  if ((2 < bVar2) || (param_2 != 1)) goto LAB_00414720;
LAB_004143a5:
  if ((byte)(bVar2 - 1) < 2) {
    *(undefined1 *)(param_1 + 0x1c) = 1;
    *(ulong *)(lVar5 + 0x18) =
         CONCAT44((int)((ulong)*(undefined8 *)(lVar5 + 0x18) >> 0x20) + 1,
                  (int)*(undefined8 *)(lVar5 + 0x18) + 1);
    goto LAB_004144b6;
  }
  local_50 = (long)sqlite3PendingByte;
  local_58[0] = 0;
  local_48 = 1;
  iVar7 = unixFileLock_isra_0(lVar5,*(undefined4 *)(param_1 + 0x18),*(undefined2 *)(param_1 + 0x1e),
                              local_58);
  if (iVar7 == 0) {
    local_48 = 0x1fe;
    local_50 = (long)(sqlite3PendingByte + 2);
    iVar7 = unixFileLock_isra_0(*(undefined8 *)(param_1 + 0x10),*(undefined4 *)(param_1 + 0x18),
                                *(undefined2 *)(param_1 + 0x1e),local_58);
    lVar9 = (long)sqlite3PendingByte;
    uVar3 = *(undefined2 *)(param_1 + 0x1e);
    uVar4 = *(undefined4 *)(param_1 + 0x18);
    uVar6 = *(undefined8 *)(param_1 + 0x10);
    if (iVar7 == 0) {
      local_58[0] = CONCAT22(local_58[0]._2_2_,2);
      local_48 = 1;
      local_50 = lVar9;
      iVar7 = unixFileLock_isra_0();
      if (iVar7 == 0) {
        *(int *)(lVar5 + 0x1c) = *(int *)(lVar5 + 0x1c) + 1;
        *(undefined4 *)(lVar5 + 0x18) = 1;
        goto LAB_004144ad;
      }
      puVar8 = (uint *)__errno_location();
      uVar11 = 0x80a;
      uVar10 = *puVar8;
    }
    else {
      puVar8 = (uint *)__errno_location();
      uVar10 = *puVar8;
      if ((int)uVar10 < 0x26) {
        if ((int)uVar10 < 1) {
          uVar11 = 0xf0a;
        }
        else {
          if ((0x2000012810U >> ((ulong)uVar10 & 0x3f) & 1) != 0) goto LAB_004146f0;
          uVar11 = 0xf0a;
          if (uVar10 == 1) {
            uVar11 = 3;
          }
        }
      }
      else {
        uVar11 = 0xf0a;
        if (uVar10 == 0x6e) {
LAB_004146f0:
          local_48 = 1;
          local_58[0] = CONCAT22(local_58[0]._2_2_,2);
          local_50 = lVar9;
          unixFileLock_isra_0(uVar6,uVar4,uVar3,local_58);
          goto LAB_00414720;
        }
      }
      local_58[0] = CONCAT22(local_58[0]._2_2_,2);
      local_48 = 1;
      local_50 = lVar9;
      unixFileLock_isra_0(uVar6,uVar4,uVar3,local_58);
    }
    *(uint *)(param_1 + 0x20) = uVar10;
    goto LAB_004144b9;
  }
LAB_004143e9:
  puVar8 = (uint *)__errno_location();
  uVar10 = *puVar8;
  if ((int)uVar10 < 0x26) {
    if ((int)uVar10 < 1) goto LAB_00414755;
    if ((0x2000012810U >> ((ulong)uVar10 & 0x3f) & 1) != 0) goto LAB_00414720;
    uVar11 = 3;
    if (uVar10 != 1) {
      uVar11 = 0xf0a;
    }
  }
  else {
    if (uVar10 == 0x6e) {
LAB_00414720:
      uVar11 = 5;
      goto LAB_004144b9;
    }
LAB_00414755:
    uVar11 = 0xf0a;
  }
  *(uint *)(param_1 + 0x20) = uVar10;
LAB_004144b9:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar11;
}

