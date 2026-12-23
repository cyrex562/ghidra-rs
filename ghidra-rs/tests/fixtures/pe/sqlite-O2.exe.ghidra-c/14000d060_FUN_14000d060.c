
ulonglong FUN_14000d060(ulonglong *param_1)

{
  ushort uVar1;
  undefined8 uVar2;
  ulonglong uVar3;
  int iVar4;
  int iVar5;
  
  uVar1 = (ushort)param_1[1];
  if ((uVar1 & 0x12) == 0) {
    if (((~uVar1 & 0x202) == 0) && (*(char *)((longlong)param_1 + 10) == '\x01'))
    goto LAB_14000d0ee;
    if ((uVar1 & 1) == 0) {
      uVar3 = FUN_140033110(param_1,1);
      return uVar3;
    }
  }
  else {
    iVar5 = *(int *)((longlong)param_1 + 0xc);
    if (((uVar1 & 0x4000) != 0) &&
       ((iVar4 = (int)*param_1 + iVar5, iVar4 != 0 && SCARRY4((int)*param_1,iVar5) == iVar4 < 0 ||
        (iVar4 = 1, (uVar1 & 0x10) != 0)))) {
      uVar2 = FUN_140032d90((longlong *)param_1,iVar4,1);
      if ((int)uVar2 != 0) {
        return 0;
      }
      FUN_1400d1de0((undefined1 (*) [16])((longlong)*(int *)((longlong)param_1 + 0xc) + param_1[2]),
                    0,(longlong)(int)*param_1);
      iVar5 = *(int *)((longlong)param_1 + 0xc) + (int)*param_1;
      *(int *)((longlong)param_1 + 0xc) = iVar5;
      uVar1 = (ushort)param_1[1] & 0xbdff;
    }
    *(ushort *)(param_1 + 1) = uVar1 | 0x10;
    if (iVar5 != 0) {
LAB_14000d0ee:
      return param_1[2];
    }
  }
  return 0;
}

