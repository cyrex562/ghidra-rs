
uchar * __memset_chk(uchar *param_1,int param_2,ulong64 param_3,ulong64 param_4)

{
  int iVar1;
  ushort uVar2;
  code *pcVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar6;
  longlong *plVar7;
  longlong lVar8;
  
  uVar4 = (ulonglong)(uint)param_2;
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar3 = (code *)SoftwareBreakpoint(1,0x1400031e8);
    (*pcVar3)();
  }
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
      lVar5 = (ulonglong)(param_2 & 0xff) * 0x101010101010101;
      *(longlong *)param_1 = lVar5;
      *(longlong *)(param_1 + (param_3 - 8)) = lVar5;
      return param_1;
    }
    lVar5 = (uVar4 & 0xff) * 0x101010101010101;
    *(longlong *)param_1 = lVar5;
    *(longlong *)(param_1 + 8) = lVar5;
  }
  else {
    lVar8 = (uVar4 & 0xff) * 0x101010101010101;
    lVar5 = (uVar4 & 0xff) * 0x101010101010101;
    uVar6 = (ulonglong)
            (param_1 + (param_3 - (longlong)((ulonglong)param_1 & 0xfffffffffffffff0)) + -0x11) >> 4
    ;
    *(longlong *)param_1 = lVar8;
    *(longlong *)(param_1 + 8) = lVar8;
    plVar7 = (longlong *)((ulonglong)param_1 & 0xfffffffffffffff0);
    do {
      uVar6 = uVar6 - 1;
      plVar7[2] = lVar5;
      plVar7[3] = lVar5;
      plVar7 = plVar7 + 2;
    } while (uVar6 != 0);
    lVar5 = (uVar4 & 0xff) * 0x101010101010101;
  }
  *(longlong *)(param_1 + (param_3 - 0x10)) = lVar5;
  *(longlong *)(param_1 + (param_3 - 8)) = lVar5;
  return param_1;
}

