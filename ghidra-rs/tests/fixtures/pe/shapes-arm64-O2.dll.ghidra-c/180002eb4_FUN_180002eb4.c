
void FUN_180002eb4(ushort *param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  int iVar1;
  ushort uVar2;
  code *pcVar3;
  uint uVar4;
  longlong lVar5;
  ulonglong uVar6;
  longlong *plVar7;
  longlong lVar8;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar3 = (code *)SoftwareBreakpoint(1,0x180002fd4);
    (*pcVar3)();
  }
  if (param_3 < 0x21) {
    if (param_3 == 0) {
      return;
    }
    uVar4 = (uint)param_2;
    if (param_3 < 5) {
      if (param_3 < 3) {
        *(char *)param_1 = (char)param_2;
        *(char *)((longlong)param_1 + (param_3 - 1)) = (char)param_2;
        return;
      }
      uVar2 = (ushort)param_2 & 0xff | (ushort)((uVar4 & 0xff) << 8);
      *param_1 = uVar2;
      *(ushort *)((longlong)param_1 + (param_3 - 2)) = uVar2;
      return;
    }
    if (param_3 < 9) {
      iVar1 = (uVar4 & 0xff) * 0x1010101;
      *(int *)param_1 = iVar1;
      *(int *)((longlong)param_1 + (param_3 - 4)) = iVar1;
      return;
    }
    if (param_3 < 0x11) {
      lVar5 = (ulonglong)(uVar4 & 0xff) * 0x101010101010101;
      *(longlong *)param_1 = lVar5;
      *(longlong *)((longlong)param_1 + (param_3 - 8)) = lVar5;
      return;
    }
    lVar5 = (param_2 & 0xff) * 0x101010101010101;
    *(longlong *)param_1 = lVar5;
    *(longlong *)(param_1 + 4) = lVar5;
  }
  else {
    lVar8 = (param_2 & 0xff) * 0x101010101010101;
    lVar5 = (param_2 & 0xff) * 0x101010101010101;
    uVar6 = (longlong)param_1 +
            (param_3 - (longlong)((ulonglong)param_1 & 0xfffffffffffffff0)) + -0x11 >> 4;
    *(longlong *)param_1 = lVar8;
    *(longlong *)(param_1 + 4) = lVar8;
    plVar7 = (longlong *)((ulonglong)param_1 & 0xfffffffffffffff0);
    do {
      uVar6 = uVar6 - 1;
      plVar7[2] = lVar5;
      plVar7[3] = lVar5;
      plVar7 = plVar7 + 2;
    } while (uVar6 != 0);
    lVar5 = (param_2 & 0xff) * 0x101010101010101;
  }
  *(longlong *)((longlong)param_1 + (param_3 - 0x10)) = lVar5;
  *(longlong *)((longlong)param_1 + (param_3 - 8)) = lVar5;
  return;
}

