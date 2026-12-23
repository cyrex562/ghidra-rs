
compiler_rt_f128__struct_0_Abi__struct_1 __floatuneitf(uchar *param_1,ulong64 param_2)

{
  uint6 *puVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  longlong lVar9;
  int *piVar10;
  ulonglong uVar11;
  undefined1 auVar13 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 cVar12;
  undefined1 auVar14 [16];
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
  cVar12.hi = uVar4;
  cVar12.lo = uVar4;
  if (uVar4 - 1 == 0 || (uVar3 & 0x3fff) == 0) {
    if ((uVar3 & 0x3fff) == 0) {
      return cVar12;
    }
    if (uVar4 != 1) {
LAB_14001c958:
      uVar6 = (ulonglong)uVar5 & 0xffff;
      if ((int)uVar6 == 0) {
        uVar4 = 0;
        if (0x72 < uVar6 * 8) {
          uVar4 = uVar6 * 8 - 0x73;
        }
      }
      else {
        piVar10 = (int *)(param_1 + uVar6);
        lVar9 = 0;
        lVar7 = uVar4 - 1;
        do {
          piVar10 = piVar10 + -1;
          lVar9 = lVar9 + LZCOUNT(*piVar10);
          if (*piVar10 != 0) break;
          bVar2 = lVar7 != 0;
          lVar7 = lVar7 + -1;
        } while (bVar2);
        uVar8 = uVar6 * 8 - lVar9;
        uVar4 = 0;
        if (0x72 < uVar8) {
          uVar4 = uVar8 - 0x73;
        }
      }
      uVar8 = uVar4 >> 5;
      uVar5 = (uint)uVar4;
      if (uVar8 != 0) {
        lVar9 = uVar8 << 2;
        piVar10 = (int *)param_1;
        do {
          if (*piVar10 != 0) {
            uVar8 = 1;
            goto LAB_14001c9f0;
          }
          lVar9 = lVar9 + -4;
          piVar10 = piVar10 + 1;
        } while (lVar9 != 0);
      }
      uVar8 = (ulonglong)
              ((*(uint *)(param_1 + uVar8 * 4) & (-1 << (ulonglong)(uVar5 & 0x1f) ^ 0xffffffffU)) !=
              0);
LAB_14001c9f0:
      if ((int)uVar6 == 0) {
        param_1 = (uchar *)0x1;
      }
      puVar1 = (uint6 *)(param_1 + (uVar4 >> 3));
      uVar11 = (ulonglong)(*(uint *)((longlong)puVar1 + 6) >> 0x10) |
               (ulonglong)*(uint *)((longlong)puVar1 + 10) << 0x10 |
               (ulonglong)*(byte *)((longlong)puVar1 + 0xe) << 0x30;
      uVar4 = uVar4 & 7;
      uVar6 = uVar11 >> uVar4;
      if (5 < (uVar5 & 7)) {
        uVar6 = (ulonglong)*(byte *)((longlong)puVar1 + 0xf) <<
                ((ulonglong)(0x73 - (uVar5 + 3 & 7)) & 0x3f) | uVar6;
      }
      auVar14._8_8_ = uVar6 & 0x7ffffffffffff;
      auVar14._0_8_ =
           (uVar11 << 1) << ((ulonglong)~(uint)uVar4 & 0x3f) |
           ((ulonglong)*puVar1 | (ulonglong)*(uint *)((longlong)puVar1 + 6) << 0x30) >> uVar4 |
           uVar8;
      local_40 = __floatuntitf((ulong128)auVar14);
      ldexp__func_45((longdouble *)&local_30,(longdouble *)&local_40,uVar5);
      return local_30;
    }
    cVar12 = __floatunsitf(*(uint *)param_1);
  }
  else if (uVar4 == 2) {
    cVar12 = __floatunditf(*(ulong64 *)param_1);
  }
  else {
    if (uVar4 == 3) {
      uVar6 = *(ulonglong *)(param_1 + 4) >> 0x20;
      uVar4 = (ulonglong)*(uint *)param_1 | *(ulonglong *)(param_1 + 4) << 0x20;
    }
    else {
      if (uVar4 != 4) goto LAB_14001c958;
      uVar4 = *(ulonglong *)param_1;
      uVar6 = *(ulonglong *)(param_1 + 8);
    }
    auVar13._8_8_ = uVar6;
    auVar13._0_8_ = uVar4;
    cVar12 = __floatuntitf((ulong128)auVar13);
  }
  return cVar12;
}

