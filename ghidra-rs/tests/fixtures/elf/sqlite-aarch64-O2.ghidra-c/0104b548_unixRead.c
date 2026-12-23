
undefined8 unixRead(long param_1,____u8 param_2,int param_3,long param_4)

{
  uint uVar1;
  int iVar2;
  __off64_t _Var3;
  int *piVar4;
  ulong uVar5;
  uint *puVar6;
  long lVar7;
  usize len;
  ____u8 puVar8;
  int iVar9;
  int iVar10;
  
  lVar7 = *(long *)(param_1 + 0x50);
  if (lVar7 - param_4 != 0 && param_4 <= lVar7) {
    if (param_4 + param_3 <= lVar7) {
      memcpyFast(param_2,(____const_u8)(*(long *)(param_1 + 0x68) + param_4),(long)param_3);
      return 0;
    }
    iVar9 = (int)(lVar7 - param_4);
    len = (usize)iVar9;
    memcpyFast(param_2,(____const_u8)(*(long *)(param_1 + 0x68) + param_4),len);
    param_2 = param_2 + len;
    param_3 = param_3 - iVar9;
    param_4 = len + param_4;
  }
  _Var3 = lseek64(*(int *)(param_1 + 0x18),param_4,0);
  if (-1 < _Var3) {
    iVar9 = 0;
    puVar8 = param_2;
    iVar10 = param_3;
    do {
      uVar5 = (*(code *)PTR_read_011187d8)(*(undefined4 *)(param_1 + 0x18),puVar8,(long)iVar10);
      iVar2 = (int)uVar5;
      if (iVar10 - iVar2 == 0) {
LAB_0104b6a8:
        uVar1 = iVar9 + iVar10;
        if (param_3 - uVar1 == 0) {
          return 0;
        }
        if (-1 < (int)uVar1) {
          *(undefined4 *)(param_1 + 0x20) = 0;
          fastMemset(param_2 + uVar1,0,(long)(int)(param_3 - uVar1));
          return 0x20a;
        }
        uVar1 = *(uint *)(param_1 + 0x20);
        goto joined_r0x0104b6fc;
      }
      if (iVar2 < 0) {
        piVar4 = __errno_location();
        if (*piVar4 != 4) {
          iVar9 = 0;
          *(int *)(param_1 + 0x20) = *piVar4;
          iVar10 = iVar2;
          goto LAB_0104b6a8;
        }
      }
      else {
        if (iVar2 == 0) {
          iVar10 = 0;
          goto LAB_0104b6a8;
        }
        iVar9 = iVar9 + iVar2;
        param_4 = (uVar5 & 0x7fffffff) + param_4;
        puVar8 = puVar8 + (uVar5 & 0x7fffffff);
        iVar10 = iVar10 - iVar2;
      }
      _Var3 = lseek64(*(int *)(param_1 + 0x18),param_4,0);
    } while (-1 < _Var3);
  }
  puVar6 = (uint *)__errno_location();
  uVar1 = *puVar6;
  *(uint *)(param_1 + 0x20) = uVar1;
  if (param_3 == -1) {
    return 0;
  }
joined_r0x0104b6fc:
  if ((uVar1 < 0x23) && ((1L << ((ulong)uVar1 & 0x3f) & 0x400000060U) != 0)) {
    return 0x210a;
  }
  return 0x10a;
}

