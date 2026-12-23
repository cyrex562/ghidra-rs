
uchar * fastMemset(uchar *param_1,int param_2,ulong64 param_3)

{
  int iVar1;
  ushort uVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong *plVar6;
  longlong lVar7;
  
  uVar3 = (ulonglong)(uint)param_2;
  if (param_3 < 0x21) {
    if (param_3 == 0) {
      return param_1;
    }
    if (param_3 < 5) {
      if (param_3 < 3) {
        *param_1 = (uchar)param_2;
        param_1[param_3 - 1] = (uchar)param_2;
        return param_1;
      }
      uVar2 = (ushort)param_2 & 0xff | (ushort)((param_2 & 0xffU) << 8);
      *(ushort *)param_1 = uVar2;
      *(ushort *)(param_1 + (param_3 - 2)) = uVar2;
      return param_1;
    }
    if (param_3 < 9) {
      iVar1 = (param_2 & 0xffU) * 0x1010101;
      *(int *)param_1 = iVar1;
      *(int *)(param_1 + (param_3 - 4)) = iVar1;
      return param_1;
    }
    if (param_3 < 0x11) {
      lVar4 = (ulonglong)(param_2 & 0xff) * 0x101010101010101;
      *(longlong *)param_1 = lVar4;
      *(longlong *)(param_1 + (param_3 - 8)) = lVar4;
      return param_1;
    }
    lVar4 = (uVar3 & 0xff) * 0x101010101010101;
    *(longlong *)param_1 = lVar4;
    *(longlong *)(param_1 + 8) = lVar4;
  }
  else {
    lVar7 = (uVar3 & 0xff) * 0x101010101010101;
    lVar4 = (uVar3 & 0xff) * 0x101010101010101;
    uVar5 = (ulonglong)
            (param_1 + (param_3 - (longlong)((ulonglong)param_1 & 0xfffffffffffffff0)) + -0x11) >> 4
    ;
    *(longlong *)param_1 = lVar7;
    *(longlong *)(param_1 + 8) = lVar7;
    plVar6 = (longlong *)((ulonglong)param_1 & 0xfffffffffffffff0);
    do {
      uVar5 = uVar5 - 1;
      plVar6[2] = lVar4;
      plVar6[3] = lVar4;
      plVar6 = plVar6 + 2;
    } while (uVar5 != 0);
    lVar4 = (uVar3 & 0xff) * 0x101010101010101;
  }
  *(longlong *)(param_1 + (param_3 - 0x10)) = lVar4;
  *(longlong *)(param_1 + (param_3 - 8)) = lVar4;
  return param_1;
}

