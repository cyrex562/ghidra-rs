
undefined8
sqlite3VdbeMemSetStr(long param_1,c_char *param_2,usize param_3,char param_4,code *param_5)

{
  long lVar1;
  long lVar2;
  usize uVar3;
  char cVar4;
  char cVar5;
  uint uVar6;
  int iVar7;
  ____u8 dest;
  usize uVar8;
  ushort uVar9;
  undefined1 uVar10;
  ulong uVar11;
  ushort uVar12;
  long lVar13;
  
  if (param_2 == (c_char *)0x0) {
    if ((*(ushort *)(param_1 + 8) & 0x2400) == 0) {
      *(undefined2 *)(param_1 + 8) = 1;
      return 0;
    }
    vdbeMemClearExternAndSetNull(param_1);
    return 0;
  }
  lVar13 = *(long *)(param_1 + 0x28);
  if (lVar13 == 0) {
    uVar11 = 1000000000;
  }
  else {
    uVar11 = (ulong)*(int *)(lVar13 + 0x88);
  }
  uVar12 = 0x10;
  if (param_4 != '\0') {
    uVar12 = 2;
  }
  if ((long)param_3 < 0) {
    if (param_4 == '\x01') {
      param_3 = strlen(param_2);
    }
    else {
      param_3 = 0;
      if (-1 < (long)uVar11) {
        do {
          if ((param_2 + param_3)[1] == 0 && param_2[param_3] == 0) goto LAB_0103c2e0;
          param_3 = param_3 + 2;
        } while ((long)param_3 <= (long)uVar11);
        param_3 = (uVar11 & 0x7ffffffffffffffe) + 2;
      }
    }
LAB_0103c2e0:
    uVar12 = uVar12 | 0x200;
    if (param_5 == (code *)0xffffffffffffffff) goto LAB_0103c2ec;
LAB_0103c1e8:
    if (((*(ushort *)(param_1 + 8) & 0x2400) != 0) || (*(int *)(param_1 + 0x20) != 0)) {
      vdbeMemClear(param_1);
    }
    *(c_char **)(param_1 + 0x10) = param_2;
    if (param_5 == sqlite3OomFault) {
      lVar13 = *(long *)(param_1 + 0x28);
      *(c_char **)(param_1 + 0x18) = param_2;
      if ((lVar13 == 0) || (*(c_char **)(lVar13 + 0x1e8) <= param_2)) {
LAB_0103c284:
        uVar6 = (*DAT_01118580)(param_2);
      }
      else if (param_2 < *(c_char **)(lVar13 + 0x1d8)) {
        if (param_2 < *(c_char **)(lVar13 + 0x1e0)) goto LAB_0103c284;
        uVar6 = (uint)*(ushort *)(lVar13 + 0x19e);
      }
      else {
        uVar6 = 0x80;
      }
      *(uint *)(param_1 + 0x20) = uVar6;
    }
    else {
      uVar9 = 0x800;
      if (param_5 != (code *)0x0) {
        uVar9 = 0x400;
      }
      *(code **)(param_1 + 0x30) = param_5;
      uVar12 = uVar12 | uVar9;
    }
  }
  else {
    if (param_5 != (code *)0xffffffffffffffff) goto LAB_0103c1e8;
LAB_0103c2ec:
    lVar1 = 1;
    if (param_4 != '\x01') {
      lVar1 = 2;
    }
    lVar2 = 0;
    if ((uVar12 & 0x200) != 0) {
      lVar2 = lVar1;
    }
    if ((long)uVar11 < (long)param_3) {
      if (lVar13 == 0) {
        return 0x12;
      }
      lVar13 = *(long *)(lVar13 + 0x158);
      goto joined_r0x0103c3ec;
    }
    uVar8 = lVar2 + param_3;
    uVar3 = uVar8;
    if ((long)uVar8 < 0x21) {
      uVar3 = 0x20;
    }
    if (*(int *)(param_1 + 0x20) < (int)uVar3) {
      iVar7 = sqlite3VdbeMemGrow(param_1,uVar3,0);
      if (iVar7 != 0) {
        return 7;
      }
      dest = *(____u8 *)(param_1 + 0x10);
    }
    else {
      dest = *(____u8 *)(param_1 + 0x18);
      *(____u8 *)(param_1 + 0x10) = dest;
      *(ushort *)(param_1 + 8) = *(ushort *)(param_1 + 8) & 0x2d;
    }
    memcpyFast(dest,param_2,uVar8);
  }
  uVar6 = (uint)param_3 & 0x7fffffff;
  *(ushort *)(param_1 + 8) = uVar12;
  *(uint *)(param_1 + 0xc) = uVar6;
  if (param_4 == '\0') {
    *(undefined1 *)(param_1 + 10) = *(undefined1 *)(*(long *)(param_1 + 0x28) + 0x60);
  }
  else {
    *(char *)(param_1 + 10) = param_4;
    if ((param_4 != '\x01') && (1 < uVar6)) {
      cVar4 = **(char **)(param_1 + 0x10);
      cVar5 = (*(char **)(param_1 + 0x10))[1];
      if ((cVar4 == -1) && (cVar5 == -2)) {
        uVar10 = 2;
      }
      else {
        if ((cVar4 != -2) || (cVar5 != -1)) goto LAB_0103c3d4;
        uVar10 = 3;
      }
      iVar7 = sqlite3VdbeMemMakeWriteable(param_1);
      if (iVar7 != 0) {
        return 7;
      }
      uVar8 = (long)*(int *)(param_1 + 0xc) - 2;
      *(int *)(param_1 + 0xc) = (int)uVar8;
      memmoveFast(*(____u8 *)(param_1 + 0x10),*(____u8 *)(param_1 + 0x10) + 2,uVar8);
      *(undefined1 *)(*(long *)(param_1 + 0x10) + (long)*(int *)(param_1 + 0xc)) = 0;
      *(undefined1 *)(*(long *)(param_1 + 0x10) + (long)*(int *)(param_1 + 0xc) + 1) = 0;
      *(undefined1 *)(param_1 + 10) = uVar10;
      *(ushort *)(param_1 + 8) = *(ushort *)(param_1 + 8) | 0x200;
    }
  }
LAB_0103c3d4:
  if ((long)param_3 <= (long)uVar11) {
    return 0;
  }
  if (*(long *)(param_1 + 0x28) == 0) {
    return 0x12;
  }
  lVar13 = *(long *)(*(long *)(param_1 + 0x28) + 0x158);
joined_r0x0103c3ec:
  if (lVar13 != 0) {
    *(undefined4 *)(lVar13 + 0x18) = 0x12;
    *(int *)(lVar13 + 0x30) = *(int *)(lVar13 + 0x30) + 1;
  }
  return 0x12;
}

