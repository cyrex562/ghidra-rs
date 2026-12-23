
undefined8 FUN_1400459b0(double *param_1)

{
  undefined8 uVar1;
  undefined4 extraout_var;
  undefined6 uVar3;
  ulonglong uVar2;
  int iVar4;
  uint uVar5;
  double local_18;
  
  uVar5 = *(uint *)((longlong)param_1 + 0xc);
  if ((((ulonglong)param_1[1] & 0x4000) != 0) &&
     ((iVar4 = *(int *)param_1 + uVar5, iVar4 != 0 && SCARRY4(*(int *)param_1,uVar5) == iVar4 < 0 ||
      (iVar4 = 1, ((ulonglong)param_1[1] & 0x10) != 0)))) {
    uVar1 = FUN_140032d90((longlong *)param_1,iVar4,1);
    if ((int)uVar1 != 0) {
      local_18 = 0.0;
      goto LAB_140045a82;
    }
    FUN_1400d1de0((undefined1 (*) [16])
                  ((longlong)*(int *)((longlong)param_1 + 0xc) + (longlong)param_1[2]),0,
                  (longlong)*(int *)param_1);
    uVar5 = *(int *)((longlong)param_1 + 0xc) + *(int *)param_1;
    *(uint *)((longlong)param_1 + 0xc) = uVar5;
    *(byte *)((longlong)param_1 + 9) = *(byte *)((longlong)param_1 + 9) & 0xbd;
  }
  iVar4 = FUN_140033c30((byte *)param_1[2],param_1,uVar5,*(byte *)((longlong)param_1 + 10));
  uVar3 = (undefined6)(CONCAT44(extraout_var,iVar4) >> 0x10);
  if (iVar4 < 1) {
    if (iVar4 != 0) {
      return CONCAT62(uVar3,8);
    }
    uVar2 = FUN_1400341c0((byte *)param_1[2],(longlong *)&local_18,
                          *(uint *)((longlong)param_1 + 0xc),*(byte *)((longlong)param_1 + 10));
    if (1 < (int)uVar2) {
      return CONCAT62((int6)(uVar2 >> 0x10),8);
    }
  }
  else {
    if (iVar4 != 1) {
      return CONCAT62(uVar3,8);
    }
    uVar2 = FUN_1400341c0((byte *)param_1[2],(longlong *)&local_18,
                          *(uint *)((longlong)param_1 + 0xc),*(byte *)((longlong)param_1 + 10));
    if ((int)uVar2 != 0) {
      return CONCAT62((int6)(uVar2 >> 0x10),8);
    }
  }
LAB_140045a82:
  *param_1 = local_18;
  return CONCAT62((int6)((ulonglong)local_18 >> 0x10),4);
}

