
ulonglong FUN_140022450(longlong *param_1,undefined8 *param_2,undefined8 param_3,longlong *param_4)

{
  byte bVar1;
  longlong *plVar2;
  longlong lVar3;
  longlong lVar4;
  uint uVar5;
  int iVar6;
  undefined4 extraout_var;
  undefined4 extraout_var_00;
  undefined4 extraout_var_01;
  ulonglong uVar7;
  
  if ((int)param_1[6] != 0) {
    return 0;
  }
  bVar1 = *(byte *)((longlong)param_1 + 0x19);
  if (bVar1 != 0) {
    if ((bVar1 & 3) != 0) {
      return 0;
    }
    if ((*(byte *)((longlong)param_2 + 0x34) & 8) != 0) {
      return 0;
    }
  }
  *(int *)((longlong)param_1 + 0xfc) = *(int *)((longlong)param_1 + 0xfc) + 1;
  param_2[4] = 0;
  if (param_1[0x24] == 0) {
    if (((*(byte *)((longlong)param_2 + 0x34) & 8) != 0) ||
       (*(char *)((longlong)param_1 + 0x15) == '\x03')) {
      iVar6 = FUN_140023250((longlong)param_1,(longlong *)0x1,(longlong *)(ulonglong)bVar1,param_4);
      uVar7 = CONCAT44(extraout_var_00,iVar6);
      if (iVar6 != 0) goto LAB_1400224fd;
    }
    iVar6 = FUN_1400234b0(param_1,(longlong)param_2);
    uVar7 = CONCAT44(extraout_var_01,iVar6);
  }
  else {
    uVar5 = FUN_1400225b0((longlong)param_2);
    uVar7 = CONCAT44(extraout_var,uVar5);
    if (uVar5 != 0) goto LAB_1400224fd;
    uVar7 = FUN_140022930((longlong)param_1,(longlong)param_2,0,(longlong *)0x0);
  }
  if ((int)uVar7 != 0) {
LAB_1400224fd:
    if (((char)uVar7 == '\r') || (((uint)uVar7 & 0xff) == 10)) {
      *(uint *)(param_1 + 6) = (uint)uVar7;
      *(undefined1 *)((longlong)param_1 + 0x15) = 6;
      param_1[0x21] = (longlong)FUN_140025ee0;
    }
    return uVar7;
  }
  plVar2 = (longlong *)param_2[3];
  lVar3 = param_2[8];
  if ((undefined8 *)plVar2[2] == param_2) {
    plVar2[2] = lVar3;
  }
  lVar4 = param_2[7];
  if (lVar4 == 0) {
    plVar2[1] = lVar3;
    if (lVar3 == 0) {
      *plVar2 = 0;
      *(undefined1 *)((longlong)plVar2 + 0x2d) = 2;
      goto LAB_140022562;
    }
  }
  else {
    *(longlong *)(lVar4 + 0x40) = lVar3;
    if (lVar3 == 0) {
      *plVar2 = lVar4;
      goto LAB_140022562;
    }
  }
  *(longlong *)(lVar3 + 0x38) = lVar4;
LAB_140022562:
  *(ushort *)((longlong)param_2 + 0x34) =
       (ushort)*(undefined4 *)((longlong)param_2 + 0x34) & 0xfff0 | 1;
  if (*(short *)((longlong)param_2 + 0x36) != 0) {
    return 0;
  }
  if (*(char *)((longlong)plVar2 + 0x2c) == '\0') {
    return 0;
  }
  (*DAT_14011cb10)(plVar2[8],*param_2,0);
  return 0;
}

