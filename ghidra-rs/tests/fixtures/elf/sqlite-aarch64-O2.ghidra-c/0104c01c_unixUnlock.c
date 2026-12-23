
undefined8 unixUnlock(long param_1,int param_2)

{
  bool bVar1;
  int iVar2;
  int *piVar3;
  undefined8 uVar4;
  long lVar5;
  long lVar6;
  undefined4 local_80 [2];
  long local_78;
  undefined8 uStack_70;
  undefined4 local_60 [2];
  long local_58;
  undefined8 uStack_50;
  
  if ((int)(uint)*(byte *)(param_1 + 0x1c) <= param_2) {
    return 0;
  }
  lVar5 = *(long *)(param_1 + 0x10);
  if (1 < *(byte *)(param_1 + 0x1c)) {
    lVar6 = lVar5;
    if (param_2 == 1) {
      local_80[0] = 0;
      local_78 = (long)sqlite3PendingByte + 2;
      uStack_70 = 0x1fe;
      if ((*(ushort *)(param_1 + 0x1e) & 3) == 1) {
        if (*(char *)(lVar5 + 0x21) == '\0') {
          uStack_50 = 0x1fe;
          local_60[0] = 1;
          local_58 = local_78;
          iVar2 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,local_60);
          if (-1 < iVar2) {
            *(undefined1 *)(lVar5 + 0x21) = 1;
            *(int *)(lVar5 + 0x1c) = *(int *)(lVar5 + 0x1c) + 1;
            goto LAB_0104c1cc;
          }
          goto LAB_0104c1d0;
        }
      }
      else {
        iVar2 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,local_80);
LAB_0104c1cc:
        param_2 = 1;
        if (iVar2 != 0) {
LAB_0104c1d0:
          piVar3 = __errno_location();
          uVar4 = 0x90a;
          goto LAB_0104c1dc;
        }
        lVar6 = *(long *)(param_1 + 0x10);
      }
    }
    local_78 = (long)sqlite3PendingByte;
    local_80[0] = 2;
    uStack_70 = 2;
    if ((*(ushort *)(param_1 + 0x1e) & 3) == 1) {
      if (*(char *)(lVar6 + 0x21) != '\0') goto LAB_0104c18c;
      local_58 = (long)(sqlite3PendingByte + 2);
      uStack_50 = 0x1fe;
      local_60[0] = 1;
      iVar2 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,local_60);
      if (-1 < iVar2) {
        *(undefined1 *)(lVar6 + 0x21) = 1;
        *(int *)(lVar6 + 0x1c) = *(int *)(lVar6 + 0x1c) + 1;
        goto LAB_0104c174;
      }
    }
    else {
      iVar2 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,local_80);
LAB_0104c174:
      if (iVar2 == 0) {
LAB_0104c18c:
        *(undefined1 *)(lVar5 + 0x20) = 1;
        goto LAB_0104c194;
      }
    }
    piVar3 = __errno_location();
    uVar4 = 0x80a;
LAB_0104c1dc:
    *(int *)(param_1 + 0x20) = *piVar3;
    return uVar4;
  }
LAB_0104c194:
  if (param_2 != 0) goto LAB_0104c2f8;
  iVar2 = *(int *)(lVar5 + 0x18) + -1;
  *(int *)(lVar5 + 0x18) = iVar2;
  if (iVar2 == 0) {
    local_78 = 0;
    uStack_70 = 0;
    local_80[0] = 2;
    if ((*(ushort *)(param_1 + 0x1e) & 3) == 1) {
      lVar6 = *(long *)(param_1 + 0x10);
      if (*(char *)(lVar6 + 0x21) != '\0') goto LAB_0104c2c0;
      local_58 = (long)sqlite3PendingByte + 2;
      local_60[0] = 1;
      uStack_50 = 0x1fe;
      iVar2 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,local_60);
      if (-1 < iVar2) {
        *(undefined1 *)(lVar6 + 0x21) = 1;
        *(int *)(lVar6 + 0x1c) = *(int *)(lVar6 + 0x1c) + 1;
        goto LAB_0104c28c;
      }
    }
    else {
      iVar2 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),6,local_80);
LAB_0104c28c:
      param_2 = 0;
      if (iVar2 == 0) {
LAB_0104c2c0:
        *(undefined1 *)(lVar5 + 0x20) = 0;
        goto LAB_0104c2c8;
      }
    }
    param_2 = 0;
    piVar3 = __errno_location();
    bVar1 = false;
    uVar4 = 0x80a;
    *(int *)(param_1 + 0x20) = *piVar3;
    *(undefined1 *)(lVar5 + 0x20) = 0;
    *(undefined1 *)(param_1 + 0x1c) = 0;
  }
  else {
LAB_0104c2c8:
    uVar4 = 0;
    bVar1 = true;
  }
  iVar2 = *(int *)(lVar5 + 0x1c) + -1;
  *(int *)(lVar5 + 0x1c) = iVar2;
  if (iVar2 == 0) {
    closePendingFds(param_1);
  }
  if (!bVar1) {
    return uVar4;
  }
LAB_0104c2f8:
  *(char *)(param_1 + 0x1c) = (char)param_2;
  return 0;
}

