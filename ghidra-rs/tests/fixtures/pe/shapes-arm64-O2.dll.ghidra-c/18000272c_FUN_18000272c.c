
void FUN_18000272c(ushort *param_1,ulonglong param_2,ulonglong param_3)

{
  int iVar1;
  ushort uVar2;
  uint uVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong *plVar6;
  longlong lVar7;
  
  if (param_3 < 0x21) {
    if (param_3 == 0) {
      return;
    }
    uVar3 = (uint)param_2;
    if (param_3 < 5) {
      if (param_3 < 3) {
        *(char *)param_1 = (char)param_2;
        *(char *)((longlong)param_1 + (param_3 - 1)) = (char)param_2;
        return;
      }
      uVar2 = (ushort)param_2 & 0xff | (ushort)((uVar3 & 0xff) << 8);
      *param_1 = uVar2;
      *(ushort *)((longlong)param_1 + (param_3 - 2)) = uVar2;
      return;
    }
    if (param_3 < 9) {
      iVar1 = (uVar3 & 0xff) * 0x1010101;
      *(int *)param_1 = iVar1;
      *(int *)((longlong)param_1 + (param_3 - 4)) = iVar1;
      return;
    }
    if (param_3 < 0x11) {
      lVar4 = (ulonglong)(uVar3 & 0xff) * 0x101010101010101;
      *(longlong *)param_1 = lVar4;
      *(longlong *)((longlong)param_1 + (param_3 - 8)) = lVar4;
      return;
    }
    lVar4 = (param_2 & 0xff) * 0x101010101010101;
    *(longlong *)param_1 = lVar4;
    *(longlong *)(param_1 + 4) = lVar4;
  }
  else {
    lVar7 = (param_2 & 0xff) * 0x101010101010101;
    lVar4 = (param_2 & 0xff) * 0x101010101010101;
    uVar5 = (longlong)param_1 +
            (param_3 - (longlong)((ulonglong)param_1 & 0xfffffffffffffff0)) + -0x11 >> 4;
    *(longlong *)param_1 = lVar7;
    *(longlong *)(param_1 + 4) = lVar7;
    plVar6 = (longlong *)((ulonglong)param_1 & 0xfffffffffffffff0);
    do {
      uVar5 = uVar5 - 1;
      plVar6[2] = lVar4;
      plVar6[3] = lVar4;
      plVar6 = plVar6 + 2;
    } while (uVar5 != 0);
    lVar4 = (param_2 & 0xff) * 0x101010101010101;
  }
  *(longlong *)((longlong)param_1 + (param_3 - 0x10)) = lVar4;
  *(longlong *)((longlong)param_1 + (param_3 - 8)) = lVar4;
  return;
}

