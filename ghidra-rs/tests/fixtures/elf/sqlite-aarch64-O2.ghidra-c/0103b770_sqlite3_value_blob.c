
undefined8 sqlite3_value_blob(int *param_1)

{
  int iVar1;
  undefined8 uVar2;
  int iVar3;
  ushort uVar4;
  
  uVar4 = *(ushort *)(param_1 + 2);
  if ((uVar4 & 0x12) == 0) {
    if ((((uVar4 ^ 0xffff) & 0x202) != 0) || (*(char *)((long)param_1 + 10) != '\x01')) {
      if ((uVar4 & 1) == 0) {
        uVar2 = valueToText(param_1,1);
        return uVar2;
      }
      return 0;
    }
    goto LAB_0103b818;
  }
  iVar1 = param_1[3];
  if ((uVar4 >> 0xe & 1) != 0) {
    iVar3 = *param_1 + iVar1;
    if (iVar3 == 0 || iVar3 < 0 != SCARRY4(*param_1,iVar1)) {
      if ((uVar4 >> 4 & 1) == 0) goto LAB_0103b7f0;
      iVar3 = 1;
    }
    iVar1 = sqlite3VdbeMemGrow(param_1,iVar3,1);
    if (iVar1 != 0) {
      return 0;
    }
    fastMemset((____u8)(*(long *)(param_1 + 4) + (long)param_1[3]),0,(long)*param_1);
    iVar1 = param_1[3] + *param_1;
    uVar4 = *(ushort *)(param_1 + 2) & 0xbdff;
    param_1[3] = iVar1;
  }
LAB_0103b7f0:
  *(ushort *)(param_1 + 2) = uVar4 | 0x10;
  if (iVar1 == 0) {
    return 0;
  }
LAB_0103b818:
  return *(undefined8 *)(param_1 + 4);
}

