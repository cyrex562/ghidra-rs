
undefined8 computeNumericType(int *param_1)

{
  int iVar1;
  int iVar2;
  undefined8 local_8;
  
  iVar1 = param_1[3];
  if ((*(ushort *)(param_1 + 2) >> 0xe & 1) != 0) {
    iVar2 = *param_1 + iVar1;
    if (iVar2 == 0 || iVar2 < 0 != SCARRY4(*param_1,iVar1)) {
      if ((*(ushort *)(param_1 + 2) >> 4 & 1) == 0) goto LAB_01073328;
      iVar2 = 1;
    }
    iVar1 = sqlite3VdbeMemGrow(param_1,iVar2,1);
    if (iVar1 != 0) {
      local_8 = 0;
      goto LAB_01073388;
    }
    fastMemset((____u8)(*(long *)(param_1 + 4) + (long)param_1[3]),0,(long)*param_1);
    iVar1 = param_1[3] + *param_1;
    param_1[3] = iVar1;
    *(ushort *)(param_1 + 2) = *(ushort *)(param_1 + 2) & 0xbdff;
  }
LAB_01073328:
  iVar1 = sqlite3AtoF(*(undefined8 *)(param_1 + 4),param_1,iVar1,*(undefined1 *)((long)param_1 + 10)
                     );
  if (iVar1 < 1) {
    if (iVar1 != 0) {
      return 8;
    }
    iVar1 = sqlite3Atoi64(*(undefined8 *)(param_1 + 4),&local_8,param_1[3],
                          *(undefined1 *)((long)param_1 + 10));
    if (1 < iVar1) {
      return 8;
    }
  }
  else if ((iVar1 != 1) ||
          (iVar1 = sqlite3Atoi64(*(undefined8 *)(param_1 + 4),&local_8,param_1[3],
                                 *(undefined1 *)((long)param_1 + 10)), iVar1 != 0)) {
    return 8;
  }
LAB_01073388:
  *(undefined8 *)param_1 = local_8;
  return 4;
}

