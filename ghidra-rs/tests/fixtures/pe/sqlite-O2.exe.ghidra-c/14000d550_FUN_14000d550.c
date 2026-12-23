
undefined8 FUN_14000d550(longlong *param_1)

{
  ushort uVar1;
  undefined8 uVar2;
  int iVar3;
  
  uVar1 = *(ushort *)(param_1 + 1);
  if ((uVar1 & 0x12) != 0) {
    if (((uVar1 & 0x4000) != 0) &&
       ((iVar3 = (int)*param_1 + *(int *)((longlong)param_1 + 0xc),
        iVar3 != 0 && SCARRY4((int)*param_1,*(int *)((longlong)param_1 + 0xc)) == iVar3 < 0 ||
        (iVar3 = 1, (uVar1 & 0x10) != 0)))) {
      uVar2 = FUN_140032d90(param_1,iVar3,1);
      if ((int)uVar2 != 0) {
        return 7;
      }
      FUN_1400d1de0((undefined1 (*) [16])((longlong)*(int *)((longlong)param_1 + 0xc) + param_1[2]),
                    0,(longlong)(int)*param_1);
      *(int *)((longlong)param_1 + 0xc) = *(int *)((longlong)param_1 + 0xc) + (int)*param_1;
      uVar1 = *(ushort *)(param_1 + 1) & 0xbdff;
      *(ushort *)(param_1 + 1) = uVar1;
    }
    if (((int)param_1[4] == 0) || (param_1[2] != param_1[3])) {
      uVar2 = FUN_140033b70(param_1);
      if ((int)uVar2 != 0) {
        return uVar2;
      }
      uVar1 = *(ushort *)(param_1 + 1);
    }
  }
  *(ushort *)(param_1 + 1) = uVar1 & 0xefff;
  return 0;
}

