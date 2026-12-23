
undefined1 ldexp__func_45(longdouble *param_1,longdouble *param_2,int param_3)

{
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  compiler_rt_comparef_Order cVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  int iVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  undefined8 uVar13;
  
  pcVar1 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)param_2;
  pcVar2 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_2 + 8);
  uVar12 = (ulonglong)(uint)param_3;
  cVar6 = __cmptf2(pcVar1,pcVar2);
  if ((cVar6 != eq) || (((ulonglong)pcVar2 & 0x7fff000000000000) == 0x7fff000000000000)) {
    uVar13 = *(undefined8 *)param_2;
    *(undefined8 *)((longlong)param_1 + 8) = *(undefined8 *)((longlong)param_2 + 8);
    *(undefined8 *)param_1 = uVar13;
    goto LAB_14000a5b8;
  }
  uVar7 = (ulonglong)pcVar1 >> 0x3f | (longlong)pcVar2 << 1;
  uVar10 = (ulonglong)pcVar2 >> 0x30 & 0x7fff;
  iVar9 = (int)LZCOUNT(uVar7);
  if (uVar7 == 0) {
    iVar9 = (int)LZCOUNT((longlong)pcVar1 << 1) + 0x40;
  }
  iVar9 = 0xf - iVar9;
  uVar7 = (ulonglong)pcVar2 & 0x8000000000000000;
  if (uVar10 != 0) {
    iVar9 = (int)uVar10;
  }
  if (param_3 < 0) {
    uVar4 = -param_3;
    if (param_3 + iVar9 == 0 || param_3 + iVar9 < 0 != SCARRY4(param_3,iVar9)) {
      if (param_3 < -0x70 - iVar9) goto LAB_14000a4b4;
      uVar12 = ((ulonglong)pcVar1 & 0xaaaaaaaaaaaaaaaa) >> 1 |
               ((ulonglong)pcVar1 & 0x5555555555555555) << 1;
      uVar12 = (uVar12 & 0xcccccccccccccccc) >> 2 | (uVar12 & 0x3333333333333333) << 2;
      uVar12 = (uVar12 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar12 & 0xf0f0f0f0f0f0f0f) << 4;
      uVar12 = (uVar12 & 0xff00ff00ff00ff00) >> 8 | (uVar12 & 0xff00ff00ff00ff) << 8;
      uVar12 = (uVar12 & 0xffff0000ffff0000) >> 0x10 | (uVar12 & 0xffff0000ffff) << 0x10;
      uVar10 = ((ulonglong)pcVar2 & 0xaaaaaaaaaaaaaaaa) >> 1 |
               ((ulonglong)pcVar2 & 0x5555555555555555) << 1;
      uVar10 = (uVar10 & 0xcccccccccccccccc) >> 2 | (uVar10 & 0x3333333333333333) << 2;
      uVar10 = (uVar10 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar10 & 0xf0f0f0f0f0f0f0f) << 4;
      uVar10 = (uVar10 & 0xff00ff00ff00ff00) >> 8 | (uVar10 & 0xff00ff00ff00ff) << 8;
      uVar10 = (uVar10 & 0xffff0000ffff0000) >> 0x10 | (uVar10 & 0xffff0000ffff) << 0x10;
      uVar3 = (1 - param_3) - iVar9;
      if ((int)uVar3 <= (int)uVar4) {
        uVar4 = uVar3;
      }
      uVar4 = uVar4 + 0x7f;
      uVar3 = (uint)LZCOUNT(uVar12 >> 0x20 | uVar12 << 0x20);
      if (pcVar1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
        uVar3 = (int)LZCOUNT(uVar10 >> 0x20 | uVar10 << 0x20) + 0x40;
      }
      uVar12 = 0x1000000000000;
      if (iVar9 < 1) {
        uVar12 = 0;
      }
      uVar12 = uVar12 | (ulonglong)pcVar2 & 0xffffffffffff;
      uVar8 = uVar12 >> ((ulonglong)uVar4 & 0x3f);
      bVar5 = (uVar4 & 0x40) == 0;
      uVar10 = uVar8;
      if (bVar5) {
        uVar10 = (uVar12 << 1) << ((ulonglong)~uVar4 & 0x3f) |
                 (ulonglong)pcVar1 >> ((ulonglong)uVar4 & 0x3f);
      }
      uVar12 = 0;
      if (bVar5) {
        uVar12 = uVar8;
      }
      if (uVar10 == 0xffffffffffffffff) {
        uVar12 = uVar12 + 1;
      }
      uVar7 = uVar7 | uVar12 >> 1;
      *(ulonglong *)param_1 =
           (uVar10 + 1 >> 1 | uVar12 << 0x3f) &
           ((ulonglong)(uVar3 == (uVar4 & 0x7f)) ^ 0xffffffffffffffff);
    }
    else {
      uVar7 = (longlong)pcVar2 - ((ulonglong)uVar4 << 0x30);
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)param_1 = pcVar1;
    }
  }
  else if (0x7ffe - iVar9 < param_3) {
    uVar7 = uVar7 | 0x7fff000000000000;
LAB_14000a4b4:
    *(undefined8 *)param_1 = 0;
  }
  else {
    if (iVar9 + param_3 < 1) {
      uVar11 = (longlong)pcVar1 << (uVar12 & 0x3f);
      uVar10 = uVar11;
      uVar8 = 0;
      if ((param_3 & 0x40U) == 0) {
        uVar10 = (longlong)pcVar2 << (uVar12 & 0x3f) |
                 ((ulonglong)pcVar1 >> 1) >> ((ulonglong)(uint)~param_3 & 0x3f);
        uVar8 = uVar11;
      }
    }
    else {
      if (0 < iVar9) {
        uVar7 = (longlong)&pcVar2->lo + (uVar12 << 0x30);
        *(compiler_rt_f128__struct_0_Abi__struct_1 **)param_1 = pcVar1;
        goto LAB_14000a5b4;
      }
      uVar4 = 1 - iVar9;
      uVar11 = (longlong)pcVar1 << ((ulonglong)uVar4 & 0x3f);
      bVar5 = (uVar4 & 0x40) == 0;
      uVar12 = uVar11;
      if (bVar5) {
        uVar12 = (longlong)pcVar2 << ((ulonglong)uVar4 & 0x3f) |
                 ((ulonglong)pcVar1 >> 1) >> ((ulonglong)(iVar9 - 2) & 0x3f);
      }
      uVar10 = uVar12 & 0xffffffffffff | (ulonglong)(uint)(iVar9 + param_3) << 0x30;
      uVar8 = 0;
      if (bVar5) {
        uVar8 = uVar11;
      }
    }
    uVar7 = uVar10 | uVar7;
    *(ulonglong *)param_1 = uVar8;
  }
LAB_14000a5b4:
  *(ulonglong *)((longlong)param_1 + 8) = uVar7;
LAB_14000a5b8:
  return (char)cVar6;
}

