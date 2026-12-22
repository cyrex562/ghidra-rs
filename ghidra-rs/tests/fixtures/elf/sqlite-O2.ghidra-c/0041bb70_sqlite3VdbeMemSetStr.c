
undefined8
sqlite3VdbeMemSetStr(long param_1,char *param_2,size_t param_3,char param_4,code *param_5)

{
  char cVar1;
  char cVar2;
  int iVar3;
  uint uVar4;
  long lVar5;
  ulong uVar6;
  long lVar7;
  size_t sVar8;
  void *__dest;
  long lVar9;
  undefined1 uVar10;
  ushort uVar11;
  uint local_48;
  
  if (param_2 == (char *)0x0) {
    if ((*(byte *)(param_1 + 9) & 0x24) == 0) {
      *(undefined2 *)(param_1 + 8) = 1;
      return 0;
    }
    vdbeMemClearExternAndSetNull();
    return 0;
  }
  lVar5 = *(long *)(param_1 + 0x28);
  sVar8 = param_3;
  if (lVar5 == 0) {
    if (param_4 == '\0') {
      if ((long)param_3 < 0) {
        uVar11 = 0x210;
        lVar9 = 1000000000;
        goto LAB_0041bd7f;
      }
      lVar9 = 1000000000;
      if (param_5 != (code *)0xffffffffffffffff) goto LAB_0041bbc0;
      uVar11 = 0x10;
LAB_0041c04e:
      if (1000000000 < (long)param_3) {
        return 0x12;
      }
      lVar9 = 1000000000;
    }
    else {
      if (-1 < (long)param_3) {
        if (param_5 != (code *)0xffffffffffffffff) {
          lVar9 = 1000000000;
          goto LAB_0041bd03;
        }
        uVar11 = 2;
        goto LAB_0041c04e;
      }
      lVar9 = 1000000000;
      uVar11 = 0x202;
      if (param_4 == '\x01') goto LAB_0041bde3;
LAB_0041bd7f:
      param_3 = 0;
      do {
        if (param_2[param_3] == '\0' && param_2[param_3 + 1] == '\0') break;
        param_3 = param_3 + 2;
      } while ((long)param_3 <= (long)(int)lVar9);
      if (param_5 != (code *)0xffffffffffffffff) {
        uVar6 = param_3 & 0xffffffff;
        local_48 = (uint)param_3 & 0x7fffffff;
        goto LAB_0041bbd0;
      }
      lVar7 = 2;
LAB_0041be85:
      sVar8 = lVar7 + param_3;
      if ((long)(int)lVar9 < (long)param_3) {
        if (lVar5 == 0) {
          return 0x12;
        }
        goto LAB_0041bf49;
      }
    }
LAB_0041be94:
    uVar6 = 0x20;
    if (0x1f < (long)sVar8) {
      uVar6 = sVar8;
    }
    if (*(int *)(param_1 + 0x20) < (int)uVar6) {
      iVar3 = sqlite3VdbeMemGrow(param_1,uVar6 & 0xffffffff,0);
      if (iVar3 != 0) {
        return 7;
      }
      __dest = *(void **)(param_1 + 0x10);
    }
    else {
      __dest = *(void **)(param_1 + 0x18);
      *(ushort *)(param_1 + 8) = *(ushort *)(param_1 + 8) & 0x2d;
      *(void **)(param_1 + 0x10) = __dest;
    }
    memcpy(__dest,param_2,sVar8);
    local_48 = (uint)param_3;
    uVar6 = param_3 & 0xffffffff;
  }
  else {
    iVar3 = *(int *)(lVar5 + 0x88);
    lVar9 = (long)iVar3;
    if (param_4 == '\0') {
      if ((long)param_3 < 0) {
        uVar11 = 0x210;
LAB_0041bd76:
        if (-1 < iVar3) goto LAB_0041bd7f;
        if (param_5 != (code *)0xffffffffffffffff) {
          local_48 = 0;
          uVar6 = 0;
          param_3 = 0;
          goto LAB_0041bbd0;
        }
      }
      else {
        if (param_5 != (code *)0xffffffffffffffff) {
LAB_0041bbc0:
          uVar6 = param_3 & 0xffffffff;
          uVar11 = 0x10;
          local_48 = (uint)param_3 & 0x7fffffff;
          goto LAB_0041bbd0;
        }
        if ((long)param_3 <= (long)iVar3) {
          uVar11 = 0x10;
          goto LAB_0041be94;
        }
      }
LAB_0041bf49:
      lVar5 = *(long *)(lVar5 + 0x158);
      goto joined_r0x0041be43;
    }
    if ((long)param_3 < 0) {
      uVar11 = 0x202;
      if (param_4 != '\x01') goto LAB_0041bd76;
LAB_0041bde3:
      param_3 = strlen(param_2);
      if (param_5 != (code *)0xffffffffffffffff) {
        uVar6 = param_3 & 0xffffffff;
        uVar11 = 0x202;
        local_48 = (uint)param_3 & 0x7fffffff;
        goto LAB_0041bbd0;
      }
      uVar11 = 0x202;
      lVar7 = 1;
      goto LAB_0041be85;
    }
    if (param_5 == (code *)0xffffffffffffffff) {
      if ((long)iVar3 < (long)param_3) goto LAB_0041bf49;
      uVar11 = 2;
      goto LAB_0041be94;
    }
LAB_0041bd03:
    uVar6 = param_3 & 0xffffffff;
    uVar11 = 2;
    local_48 = (uint)param_3 & 0x7fffffff;
LAB_0041bbd0:
    if (((*(byte *)(param_1 + 9) & 0x24) != 0) || (*(int *)(param_1 + 0x20) != 0)) {
      vdbeMemClear(param_1);
    }
    *(char **)(param_1 + 0x10) = param_2;
    if (param_5 == sqlite3OomFault) {
      lVar5 = *(long *)(param_1 + 0x28);
      *(char **)(param_1 + 0x18) = param_2;
      if ((lVar5 == 0) || (*(char **)(lVar5 + 0x1e8) <= param_2)) {
LAB_0041bfc0:
        uVar4 = (*DAT_004d9198)(param_2);
      }
      else {
        uVar4 = 0x80;
        if (param_2 < *(char **)(lVar5 + 0x1d8)) {
          if (param_2 < *(char **)(lVar5 + 0x1e0)) goto LAB_0041bfc0;
          uVar4 = (uint)*(ushort *)(lVar5 + 0x19e);
        }
      }
      *(uint *)(param_1 + 0x20) = uVar4;
    }
    else {
      *(code **)(param_1 + 0x30) = param_5;
      uVar11 = uVar11 | (-(ushort)(param_5 == (code *)0x0) & 0x400) + 0x400;
    }
  }
  *(uint *)(param_1 + 0xc) = local_48;
  *(ushort *)(param_1 + 8) = uVar11;
  if (param_4 == '\0') {
    lVar5 = *(long *)(param_1 + 0x28);
    *(undefined1 *)(param_1 + 10) = *(undefined1 *)(lVar5 + 0x60);
    if ((long)param_3 <= lVar9) {
      return 0;
    }
  }
  else {
    *(char *)(param_1 + 10) = param_4;
    if ((param_4 != '\x01') && ((uVar6 & 0x7ffffffe) != 0)) {
      cVar1 = **(char **)(param_1 + 0x10);
      cVar2 = (*(char **)(param_1 + 0x10))[1];
      if ((cVar1 != -2) || (uVar10 = 3, cVar2 != -1)) {
        if ((cVar2 != -2) || (cVar1 != -1)) goto LAB_0041bcd0;
        uVar10 = 2;
      }
      iVar3 = sqlite3VdbeMemMakeWriteable(param_1);
      if (iVar3 != 0) {
        return 7;
      }
      iVar3 = *(int *)(param_1 + 0xc) + -2;
      *(int *)(param_1 + 0xc) = iVar3;
      memmove(*(void **)(param_1 + 0x10),(void *)((long)*(void **)(param_1 + 0x10) + 2),(long)iVar3)
      ;
      *(undefined1 *)(*(long *)(param_1 + 0x10) + (long)*(int *)(param_1 + 0xc)) = 0;
      *(undefined1 *)(*(long *)(param_1 + 0x10) + 1 + (long)*(int *)(param_1 + 0xc)) = 0;
      *(ushort *)(param_1 + 8) = *(ushort *)(param_1 + 8) | 0x200;
      *(undefined1 *)(param_1 + 10) = uVar10;
    }
LAB_0041bcd0:
    if ((long)param_3 <= lVar9) {
      return 0;
    }
    lVar5 = *(long *)(param_1 + 0x28);
    if (lVar5 == 0) {
      return 0x12;
    }
  }
  lVar5 = *(long *)(lVar5 + 0x158);
joined_r0x0041be43:
  if (lVar5 != 0) {
    *(int *)(lVar5 + 0x30) = *(int *)(lVar5 + 0x30) + 1;
    *(undefined4 *)(lVar5 + 0x18) = 0x12;
  }
  return 0x12;
}

