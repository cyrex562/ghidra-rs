
undefined8 sqlite3VdbeMemMakeWriteable(int *param_1)

{
  int iVar1;
  undefined8 uVar2;
  ushort uVar3;
  
  uVar3 = *(ushort *)(param_1 + 2);
  if ((uVar3 & 0x12) == 0) goto LAB_0103bd98;
  if ((uVar3 >> 0xe & 1) != 0) {
    iVar1 = *param_1 + param_1[3];
    if (iVar1 == 0 || iVar1 < 0 != SCARRY4(*param_1,param_1[3])) {
      if ((uVar3 >> 4 & 1) == 0) goto LAB_0103bd74;
      iVar1 = 1;
    }
    iVar1 = sqlite3VdbeMemGrow(param_1,iVar1,1);
    if (iVar1 != 0) {
      return 7;
    }
    fastMemset((____u8)(*(long *)(param_1 + 4) + (long)param_1[3]),0,(long)*param_1);
    uVar3 = *(ushort *)(param_1 + 2) & 0xbdff;
    param_1[3] = param_1[3] + *param_1;
    *(ushort *)(param_1 + 2) = uVar3;
  }
LAB_0103bd74:
  if ((param_1[8] == 0) || (*(long *)(param_1 + 4) != *(long *)(param_1 + 6))) {
    uVar2 = vdbeMemAddTerminator(param_1);
    if ((int)uVar2 != 0) {
      return uVar2;
    }
    uVar3 = *(ushort *)(param_1 + 2);
  }
LAB_0103bd98:
  *(ushort *)(param_1 + 2) = uVar3 & 0xefff;
  return 0;
}

