
/* WARNING: Removing unreachable block (ram,0x00479490) */
/* WARNING: Removing unreachable block (ram,0x0047943c) */
/* WARNING: Removing unreachable block (ram,0x00479560) */
/* WARNING: Removing unreachable block (ram,0x004796a8) */
/* WARNING: Removing unreachable block (ram,0x00479764) */
/* WARNING: Removing unreachable block (ram,0x0047986c) */
/* WARNING: Removing unreachable block (ram,0x00479344) */
/* WARNING: Removing unreachable block (ram,0x0047982c) */
/* WARNING: Removing unreachable block (ram,0x00479758) */
/* WARNING: Removing unreachable block (ram,0x004795a4) */
/* WARNING: Removing unreachable block (ram,0x00479554) */
/* WARNING: Removing unreachable block (ram,0x004794c0) */
/* WARNING: Removing unreachable block (ram,0x00479474) */
/* WARNING: Removing unreachable block (ram,0x0047938c) */

undefined8 ******
__fixunstfei(undefined8 ******local_res7ef,undefined8 param_2,undefined8 param_3,
            undefined8 ******param_4,ulonglong param_5,undefined8 ******param_6,
            undefined8 ******param_7)

{
  undefined8 ******ppppppuVar1;
  undefined8 *puVar2;
  undefined4 uVar4;
  longlong lVar3;
  undefined8 ******ppppppuVar5;
  ulonglong uVar6;
  undefined8 ******ppppppuVar7;
  ulonglong uVar8;
  undefined8 ******ppppppuVar9;
  undefined8 ******ppppppuVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  undefined8 ******ppppppuVar14;
  byte bVar15;
  longlong lVar16;
  undefined8 ******local_res74f [2];
  undefined8 ******local_res75f [2];
  undefined8 ******local_res76f [2];
  undefined8 ******local_res77f;
  undefined8 ******local_res78f;
  undefined8 ******local_res79f;
  ulonglong local_res7a7;
  undefined8 ******local_res7af;
  ulonglong local_res7b7;
  undefined8 ******local_res7bf [2];
  undefined8 ******local_res7cf [2];
  undefined8 ******local_res7df;
  ulonglong local_res7e7;
  
  ppppppuVar5 = param_7;
  if (param_7 == (undefined8 ******)0x0) {
    ppppppuVar1 = param_6;
    uVar6 = 1;
  }
  else {
    lVar3 = (((longlong)param_7 + 7U & 0x1fff8) >> 3) - 1;
    ppppppuVar1 = (undefined8 ******)0x10;
    if ((int)lVar3 != 0) {
      ppppppuVar1 = (undefined8 ******)(lVar3 << 0x30);
      __clzdi2();
    }
    uVar11 = 1L << (0x10U - (char)ppppppuVar1 & 0x1f) & 0xffffffff0001ffff;
    uVar6 = 0x10;
    if ((uint)uVar11 < 0x10) {
      uVar6 = uVar11;
    }
  }
  uVar11 = ((((ulonglong)param_7 & 0xfff8) >> 3) + (ulonglong)(((ulonglong)param_7 & 7) != 0) +
           uVar6) - 1 & -uVar6;
  uVar6 = uVar11 & 0xffff;
  uVar8 = uVar6 >> 2;
  if (uVar8 < 2) {
    if (uVar8 == 0) {
      return param_6;
    }
    if (uVar8 == 1) {
      uVar4 = SUB84(&local_res7df,0);
      local_res7df = param_4;
      local_res7e7 = param_5;
      _Qp_qtoui();
      *(undefined4 *)param_6 = uVar4;
      return param_6;
    }
  }
  else {
    if (uVar8 == 4) {
      __fixunstfti(param_4,param_5);
      *(int *)param_6 = (int)((ulonglong)ppppppuVar1 >> 0x20);
      *(int *)((longlong)param_6 + 4) = (int)ppppppuVar1;
      *(int *)(param_6 + 1) = (int)((ulonglong)ppppppuVar5 >> 0x20);
      *(int *)((longlong)param_6 + 0xc) = (int)ppppppuVar5;
      return param_6;
    }
    if (uVar8 == 3) {
      __fixunstfti(param_4,param_5);
      *(int *)param_6 = (int)ppppppuVar1;
      *(int *)((longlong)param_6 + 4) = (int)((ulonglong)ppppppuVar5 >> 0x20);
      *(int *)(param_6 + 1) = (int)ppppppuVar5;
      return param_6;
    }
    if (uVar8 == 2) {
      puVar2 = &local_res7ef;
      local_res7ef = param_4;
      _Qp_qtoux();
      *(int *)param_6 = (int)((ulonglong)puVar2 >> 0x20);
      *(int *)((longlong)param_6 + 4) = (int)puVar2;
      return param_6;
    }
  }
  *(ulonglong *)((ulonglong)local_res7cf | 8) = param_5;
  ppppppuVar9 = *(undefined8 *******)((ulonglong)local_res7cf | 8);
  local_res7cf[0] = param_4;
  if (((ushort)((ulonglong)param_4 >> 0x30) & 0x7fff) == 0x7fff) {
LAB_004795fc:
    lVar3 = 0;
    ppppppuVar10 = param_4;
  }
  else if (((ulonglong)param_4 & 0x7fff000000000000) == 0) {
    if (ppppppuVar9 == (undefined8 ******)0x0 && ((ulonglong)param_4 & 0xffffffffffff) == 0)
    goto LAB_004795fc;
    uVar12 = (longlong)param_4 << 0x10 | (ulonglong)ppppppuVar9 >> 0x30;
    uVar8 = uVar12;
    __clzdi2();
    lVar3 = (longlong)ppppppuVar9 << 0x10;
    __clzdi2();
    uVar13 = lVar3 + 0x40;
    if (uVar12 != 0) {
      uVar13 = uVar8;
    }
    ppppppuVar1 = param_4;
    __ashlti3(param_4,ppppppuVar9,uVar13 + 1 & 0x7f);
    uVar8 = 0;
    ppppppuVar10 = (undefined8 ******)0x0;
    if (((uint)uVar13 & 0x7f) < 0x6f) {
      uVar8 = (ulonglong)ppppppuVar1 & 0xffffffffffff;
      ppppppuVar10 = ppppppuVar9;
    }
    lVar3 = 0xffffc002 - uVar13;
    ppppppuVar5 = ppppppuVar9;
    ppppppuVar9 = ppppppuVar10;
    ppppppuVar10 = (undefined8 ******)
                   ((ulonglong)param_4 & 0x8000000000000000 | uVar8 | 0x3ffe000000000000);
  }
  else {
    ppppppuVar10 = (undefined8 ******)((ulonglong)param_4 & 0x8000ffffffffffff | 0x3ffe000000000000)
    ;
    lVar3 = ((ulonglong)param_4 >> 0x30 & 0xffffffff00007fff) + 0xffffc002;
  }
  *(ulonglong *)((ulonglong)local_res7bf | 8) = (ulonglong)ppppppuVar9;
  lVar16 = 0x71;
  if (0x71 < (int)lVar3) {
    lVar16 = lVar3;
  }
  uVar8 = lVar16 + 0x7fffff8f;
  local_res7bf[0] = ppppppuVar10;
  if (0x71 < (int)lVar3) {
    param_5 = *(ulonglong *)((ulonglong)local_res7bf | 8);
    ppppppuVar1 = &local_res7af;
    ppppppuVar5 = &local_res79f;
    local_res79f = ppppppuVar10;
    local_res7a7 = param_5;
    local_res7af = ppppppuVar10;
    local_res7b7 = param_5;
    _Qp_cmp();
    param_4 = ppppppuVar10;
    if ((int)ppppppuVar1 != 3) {
      local_res78f = ppppppuVar10;
      if (((ulonglong)ppppppuVar10 & 0x7fffffffffffffff) < 0x7fff000000000000) {
        uVar13 = ((ulonglong)ppppppuVar10 & 0x7fffffffffffffff) >> 0x30;
        if (uVar13 == 0) {
          ppppppuVar14 = (undefined8 ******)
                         ((longlong)ppppppuVar10 << 1 | (ulonglong)ppppppuVar9 >> 0x3f);
          ppppppuVar1 = (undefined8 ******)((longlong)ppppppuVar9 << 1);
          if (ppppppuVar1 == (undefined8 ******)0x0 && ppppppuVar14 == (undefined8 ******)0x0) {
            ppppppuVar7 = (undefined8 ******)0x80;
          }
          else {
            __clzdi2();
            ppppppuVar7 = ppppppuVar1 + 8;
            ppppppuVar1 = ppppppuVar14;
            __clzdi2();
            if (ppppppuVar14 != (undefined8 ******)0x0) {
              ppppppuVar7 = ppppppuVar1;
            }
          }
          uVar13 = 0xf - (longlong)ppppppuVar7;
        }
        else if (0x7f8d < (ushort)(((ulonglong)ppppppuVar10 & 0x7fffffffffffffff) >> 0x30)) {
          if (((ulonglong)ppppppuVar10 & 0x8000000000000000) == 0) {
            lVar3 = 0x1888;
          }
          else {
            lVar3 = 0x1890;
          }
          param_5 = (*(undefined8 **)((longlong)&_GLOBAL_OFFSET_TABLE_ + lVar3))[1];
          param_4 = (undefined8 ******)**(undefined8 **)((longlong)&_GLOBAL_OFFSET_TABLE_ + lVar3);
          local_res77f = ppppppuVar10;
          goto LAB_00479860;
        }
        uVar12 = (ulonglong)ppppppuVar10 & 0x8000000000000000;
        if ((int)(uVar13 + 0x71) == 0) {
          local_res74f[0] = (undefined8 ******)((longlong)ppppppuVar9 << 0x31 | uVar12);
          *(ulonglong *)((ulonglong)local_res74f | 8) = 0;
          param_5 = *(ulonglong *)((ulonglong)local_res74f | 8);
          param_4 = local_res74f[0];
        }
        else if ((int)uVar13 < 1) {
          __ashlti3(ppppppuVar10,ppppppuVar9,1 - uVar13 & 0xffffffff);
          *(ulonglong *)((ulonglong)local_res75f | 8) = (ulonglong)ppppppuVar9;
          local_res75f[0] =
               (undefined8 ******)
               ((ulonglong)ppppppuVar10 & 0xffffffffffff | uVar13 + 0x71 << 0x30 | uVar12);
          param_5 = *(ulonglong *)((ulonglong)local_res75f | 8);
          ppppppuVar1 = ppppppuVar10;
          ppppppuVar5 = ppppppuVar9;
          param_4 = local_res75f[0];
        }
        else {
          *(ulonglong *)((ulonglong)local_res76f | 8) = (ulonglong)ppppppuVar9;
          local_res76f[0] = ppppppuVar10 + 0xe200000000000;
          param_5 = *(ulonglong *)((ulonglong)local_res76f | 8);
          param_4 = local_res76f[0];
        }
      }
    }
  }
LAB_00479860:
  __fixunstfti(param_4,param_5);
  if ((uVar11 & 0xffff) == 0) {
    param_6 = (undefined8 ******)0x1;
  }
  else {
    uVar11 = 0;
    do {
      *(undefined4 *)((longlong)param_6 + uVar11) = 0;
      uVar11 = uVar11 + 4;
    } while (uVar6 != uVar11);
  }
  param_6 = (undefined8 ******)((longlong)param_6 + (uVar6 - ((uVar8 & 0x7fffffff) >> 3)));
  bVar15 = (byte)uVar8 & 7;
  uVar6 = (longlong)ppppppuVar1 << bVar15 | ((ulonglong)ppppppuVar5 >> 1) >> (bVar15 ^ 0x3f);
  lVar3 = (longlong)ppppppuVar5 << bVar15;
  if ((uVar8 & 7) != 7) {
    uVar6 = ((ulonglong)*(byte *)((longlong)param_6 + -0xf) & -2L << bVar15) << 0x30 | uVar6;
  }
  *(char *)((longlong)param_6 + -0xf) = (char)(uVar6 >> 0x30);
  *(char *)((longlong)param_6 + -0xe) = (char)(uVar6 >> 0x28);
  *(char *)((longlong)param_6 + -0xd) = (char)(uVar6 >> 0x20);
  *(char *)((longlong)param_6 + -0xc) = (char)(uVar6 >> 0x18);
  *(char *)((longlong)param_6 + -0xb) = (char)(uVar6 >> 0x10);
  *(char *)((longlong)param_6 + -10) = (char)(uVar6 >> 8);
  *(char *)((longlong)param_6 + -9) = (char)uVar6;
  *(char *)(param_6 + -1) = (char)((ulonglong)lVar3 >> 0x38);
  *(char *)((longlong)param_6 + -7) = (char)((ulonglong)lVar3 >> 0x30);
  *(char *)((longlong)param_6 + -6) = (char)((ulonglong)lVar3 >> 0x28);
  *(char *)((longlong)param_6 + -5) = (char)((ulonglong)lVar3 >> 0x20);
  *(char *)((longlong)param_6 + -4) = (char)((ulonglong)lVar3 >> 0x18);
  *(char *)((longlong)param_6 + -3) = (char)((ulonglong)lVar3 >> 0x10);
  *(char *)((longlong)param_6 + -2) = (char)((ulonglong)lVar3 >> 8);
  *(byte *)((longlong)param_6 + -1) =
       (byte)lVar3 | *(byte *)((longlong)param_6 + -1) & ~(byte)(-1L << bVar15);
  return param_6;
}

