
compiler_rt_f128__struct_0_Abi__struct_1 __floateitf(uchar *param_1,ulong64 param_2)

{
  uint6 *puVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  int iVar6;
  longlong lVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
  int *piVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  undefined1 auVar15 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 cVar14;
  undefined1 auVar16 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 local_40;
  compiler_rt_f128__struct_0_Abi__struct_1 local_30;
  
  uVar5 = 1;
  if ((param_2 != 0) &&
     (uVar3 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar5 = uVar3 & 0x1ffff, (uVar3 & 0x1fff0) != 0)) {
    uVar5 = 0x10;
  }
  uVar3 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar3 = uVar3 + 1;
  }
  uVar5 = (uVar3 + uVar5) - 1 & -uVar5;
  uVar3 = uVar5 >> 2;
  uVar4 = (ulonglong)uVar3 & 0x3fff;
  cVar14.hi = uVar4;
  cVar14.lo = uVar4;
  lVar10 = uVar4 - 1;
  if (lVar10 == 0 || (uVar3 & 0x3fff) == 0) {
    if ((uVar3 & 0x3fff) == 0) {
      return cVar14;
    }
    if (uVar4 != 1) {
LAB_14001dda0:
      uVar4 = (ulonglong)uVar5 & 0xffff;
      iVar6 = (int)uVar4;
      if (iVar6 == 0) {
        lVar9 = 0;
      }
      else {
        lVar9 = 0;
        lVar7 = lVar10;
        do {
          lVar9 = lVar9 + LZCOUNT(*(uint *)(param_1 + lVar7 * 4) ^
                                  *(int *)(param_1 + lVar10 * 4) >> 0x1f);
          if (*(uint *)(param_1 + lVar7 * 4) != *(int *)(param_1 + lVar10 * 4) >> 0x1f) break;
          bVar2 = lVar7 != 0;
          lVar7 = lVar7 + -1;
        } while (bVar2);
      }
      uVar8 = (uVar4 << 3 | 1) - lVar9;
      uVar4 = 0;
      if (0x73 < uVar8) {
        uVar4 = uVar8 - 0x74;
      }
      uVar8 = uVar4 >> 5;
      uVar5 = (uint)uVar4;
      if (uVar8 != 0) {
        lVar10 = uVar8 << 2;
        piVar11 = (int *)param_1;
        do {
          if (*piVar11 != 0) {
            uVar8 = 1;
            goto LAB_14001de30;
          }
          lVar10 = lVar10 + -4;
          piVar11 = piVar11 + 1;
        } while (lVar10 != 0);
      }
      uVar8 = (ulonglong)
              ((*(uint *)(param_1 + uVar8 * 4) & (-1 << (ulonglong)(uVar5 & 0x1f) ^ 0xffffffffU)) !=
              0);
LAB_14001de30:
      if (iVar6 == 0) {
        param_1 = (uchar *)0x1;
      }
      puVar1 = (uint6 *)(param_1 + (uVar4 >> 3));
      uVar12 = (ulonglong)(*(uint *)((longlong)puVar1 + 6) >> 0x10) |
               (ulonglong)*(uint *)((longlong)puVar1 + 10) << 0x10 |
               (ulonglong)*(byte *)((longlong)puVar1 + 0xe) << 0x30;
      uVar4 = uVar4 & 7;
      uVar13 = uVar12 >> uVar4;
      if (4 < (uVar5 & 7)) {
        uVar13 = (ulonglong)*(byte *)((longlong)puVar1 + 0xf) << (0x74 - (uVar5 & 3) & 0x3f) |
                 uVar13;
      }
      auVar16._0_8_ =
           (uVar12 << 1) << ((ulonglong)~(uint)uVar4 & 0x3f) |
           ((ulonglong)*puVar1 | (ulonglong)*(uint *)((longlong)puVar1 + 6) << 0x30) >> uVar4 |
           uVar8;
      auVar16._8_8_ = (longlong)(uVar13 << 0xc) >> 0xc;
      local_40 = __floattitf((ulong128)auVar16);
      ldexp__func_45((longdouble *)&local_30,(longdouble *)&local_40,uVar5);
      return local_30;
    }
    cVar14 = __floatsitf(*(int *)param_1);
  }
  else if (uVar4 == 2) {
    cVar14 = __floatditf(*(long64 *)param_1);
  }
  else {
    if (uVar4 == 3) {
      uVar4 = (ulonglong)*(uint *)param_1 | *(longlong *)(param_1 + 4) << 0x20;
      lVar10 = *(longlong *)(param_1 + 4) >> 0x20;
    }
    else {
      if (uVar4 != 4) goto LAB_14001dda0;
      uVar4 = *(ulonglong *)param_1;
      lVar10 = *(longlong *)(param_1 + 8);
    }
    auVar15._8_8_ = lVar10;
    auVar15._0_8_ = uVar4;
    cVar14 = __floattitf((ulong128)auVar15);
  }
  return cVar14;
}

