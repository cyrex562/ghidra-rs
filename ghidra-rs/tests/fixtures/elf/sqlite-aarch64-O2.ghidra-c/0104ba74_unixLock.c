
int unixLock(long param_1,uint param_2)

{
  bool bVar1;
  byte bVar2;
  ushort uVar3;
  int iVar4;
  int iVar5;
  uint *puVar6;
  int *piVar7;
  short sVar8;
  long lVar9;
  uint uVar10;
  byte bVar11;
  long lVar12;
  short local_90;
  undefined2 local_8e;
  long local_88;
  undefined8 local_80;
  undefined4 local_70 [2];
  long local_68;
  undefined8 uStack_60;
  
  bVar11 = *(byte *)(param_1 + 0x1c);
  if ((int)param_2 <= (int)(uint)bVar11) {
    return 0;
  }
  lVar9 = *(long *)(param_1 + 0x10);
  bVar2 = *(byte *)(lVar9 + 0x20);
  if (bVar11 == bVar2) {
    if (param_2 == 1) goto LAB_0104bb10;
    local_8e = 0;
    if (param_2 == 4) {
      if (bVar11 < 3) {
        sVar8 = 1;
        goto LAB_0104bb4c;
      }
LAB_0104bc4c:
      if (1 < *(int *)(lVar9 + 0x18)) {
        iVar4 = 5;
        goto LAB_0104be7c;
      }
LAB_0104bc94:
      iVar4 = sqlite3PendingByte + 2;
      local_80 = 0x1fe;
    }
    else {
LAB_0104bc44:
      if (param_2 == 4) goto LAB_0104bc4c;
      if (param_2 != 2) goto LAB_0104bc94;
      iVar4 = sqlite3PendingByte + 1;
      local_80 = 1;
    }
    local_90 = 1;
    local_88 = (long)iVar4;
    if ((*(ushort *)(param_1 + 0x1e) & 3) == 1) {
      lVar12 = *(long *)(param_1 + 0x10);
      if (*(char *)(lVar12 + 0x21) != '\0') goto LAB_0104c00c;
      local_68 = (long)(sqlite3PendingByte + 2);
      uStack_60 = 0x1fe;
      local_70[0] = 1;
      iVar4 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,local_70);
      if (-1 < iVar4) {
        *(undefined1 *)(lVar12 + 0x21) = 1;
        *(int *)(lVar12 + 0x1c) = *(int *)(lVar12 + 0x1c) + 1;
        goto LAB_0104bd38;
      }
    }
    else {
      iVar4 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,&local_90);
LAB_0104bd38:
      if (iVar4 == 0) goto LAB_0104c00c;
    }
    puVar6 = (uint *)__errno_location();
    uVar10 = *puVar6;
    iVar4 = 5;
    if (uVar10 < 0x26) {
      if ((1L << ((ulong)uVar10 & 0x3f) & 0x2000012810U) == 0) {
        if ((ulong)uVar10 != 1) goto LAB_0104be60;
        iVar4 = 3;
        goto LAB_0104be70;
      }
    }
    else {
LAB_0104be60:
      if (uVar10 != 0x6e) {
        iVar4 = 0xf0a;
LAB_0104be70:
        *(uint *)(param_1 + 0x20) = uVar10;
      }
    }
    if (param_2 != 4) {
      return iVar4;
    }
LAB_0104be7c:
    *(undefined1 *)(param_1 + 0x1c) = 3;
    *(undefined1 *)(lVar9 + 0x20) = 3;
    return iVar4;
  }
  if (1 < param_2) {
    return 5;
  }
  if (2 < bVar2) {
    return 5;
  }
LAB_0104bb10:
  if (bVar2 - 1 < 2) {
    *(undefined1 *)(param_1 + 0x1c) = 1;
    *(ulong *)(lVar9 + 0x18) =
         CONCAT44((int)((ulong)*(undefined8 *)(lVar9 + 0x18) >> 0x20) + 1,
                  (int)*(undefined8 *)(lVar9 + 0x18) + 1);
    return 0;
  }
  sVar8 = 0;
LAB_0104bb4c:
  local_80 = 1;
  local_8e = 0;
  uVar3 = *(ushort *)(param_1 + 0x1e);
  local_88 = (long)sqlite3PendingByte;
  local_90 = sVar8;
  if ((uVar3 & 3) == 1) {
    if (*(char *)(lVar9 + 0x21) == '\0') {
      local_68 = local_88 + 2;
      uStack_60 = 0x1fe;
      local_70[0] = 1;
      iVar4 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,local_70);
      if (iVar4 < 0) goto LAB_0104bba8;
      *(undefined1 *)(lVar9 + 0x21) = 1;
      *(int *)(lVar9 + 0x1c) = *(int *)(lVar9 + 0x1c) + 1;
      goto joined_r0x0104bba4;
    }
    if (sVar8 != 0) goto LAB_0104bc44;
    lVar12 = lVar9;
  }
  else {
    iVar4 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,&local_90);
joined_r0x0104bba4:
    if (iVar4 != 0) {
LAB_0104bba8:
      puVar6 = (uint *)__errno_location();
      uVar10 = *puVar6;
      if (uVar10 < 0x26) {
        if ((1L << ((ulong)uVar10 & 0x3f) & 0x2000012810U) != 0) {
          return 5;
        }
        if ((ulong)uVar10 == 1) {
          *(uint *)(param_1 + 0x20) = uVar10;
          return 3;
        }
      }
      if (uVar10 == 0x6e) {
        return 5;
      }
      *(uint *)(param_1 + 0x20) = uVar10;
      return 0xf0a;
    }
    if (sVar8 != 0) goto LAB_0104bc44;
    lVar12 = *(long *)(param_1 + 0x10);
    uVar3 = *(ushort *)(param_1 + 0x1e);
  }
  local_88 = (long)(sqlite3PendingByte + 2);
  local_80 = 0x1fe;
  if ((uVar3 & 3) == 1) {
    bVar11 = 1;
    if (*(char *)(lVar12 + 0x21) == '\0') {
      uStack_60 = 0x1fe;
      local_70[0] = 1;
      local_68 = local_88;
      iVar4 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,local_70);
      if (-1 < iVar4) {
        *(undefined1 *)(lVar12 + 0x21) = 1;
        *(int *)(lVar12 + 0x1c) = *(int *)(lVar12 + 0x1c) + 1;
        if (iVar4 == 0) goto LAB_0104bed4;
      }
      goto LAB_0104bde8;
    }
    iVar4 = 0;
    uVar10 = 0;
  }
  else {
    iVar4 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,&local_90);
    if (iVar4 == 0) {
LAB_0104bed4:
      iVar4 = 0;
      uVar10 = 0;
      bVar11 = 1;
    }
    else {
LAB_0104bde8:
      puVar6 = (uint *)__errno_location();
      uVar10 = *puVar6;
      bVar11 = 0;
      iVar4 = 5;
      if (uVar10 < 0x26) {
        if ((1L << ((ulong)uVar10 & 0x3f) & 0x2000012810U) == 0) {
          if ((ulong)uVar10 != 1) goto LAB_0104bf98;
          bVar11 = 0;
          iVar4 = 3;
        }
      }
      else {
LAB_0104bf98:
        if (uVar10 != 0x6e) {
          bVar11 = 0;
          iVar4 = 0xf0a;
        }
      }
    }
  }
  local_88 = (long)sqlite3PendingByte;
  local_80 = 1;
  local_90 = 2;
  if ((*(ushort *)(param_1 + 0x1e) & 3) == 1) {
    lVar12 = *(long *)(param_1 + 0x10);
    if (*(char *)(lVar12 + 0x21) == '\0') {
      local_68 = local_88 + 2;
      uStack_60 = 0x1fe;
      local_70[0] = 1;
      iVar5 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,local_70);
      if (iVar5 < 0) {
        iVar5 = 1;
      }
      else {
        *(undefined1 *)(lVar12 + 0x21) = 1;
        *(int *)(lVar12 + 0x1c) = *(int *)(lVar12 + 0x1c) + 1;
      }
      goto LAB_0104bfb4;
    }
  }
  else {
    iVar5 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,&local_90);
LAB_0104bfb4:
    bVar1 = (bool)(bVar11 ^ 1);
    if (iVar5 == 0) {
      bVar1 = true;
    }
    if (!bVar1) {
      piVar7 = __errno_location();
      *(int *)(param_1 + 0x20) = *piVar7;
      return 0x80a;
    }
  }
  if (iVar4 != 0) {
    if (iVar4 == 5) {
      return 5;
    }
    *(uint *)(param_1 + 0x20) = uVar10;
    return iVar4;
  }
  *(undefined4 *)(lVar9 + 0x18) = 1;
  *(int *)(lVar9 + 0x1c) = *(int *)(lVar9 + 0x1c) + 1;
LAB_0104c00c:
  *(char *)(param_1 + 0x1c) = (char)param_2;
  *(char *)(lVar9 + 0x20) = (char)param_2;
  return 0;
}

