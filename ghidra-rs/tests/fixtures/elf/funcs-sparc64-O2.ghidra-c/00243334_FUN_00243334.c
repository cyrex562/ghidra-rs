
/* WARNING: Removing unreachable block (ram,0x00243458) */
/* WARNING: Removing unreachable block (ram,0x00243568) */
/* WARNING: Removing unreachable block (ram,0x002436b4) */
/* WARNING: Removing unreachable block (ram,0x00243334) */
/* WARNING: Removing unreachable block (ram,0x0024361c) */
/* WARNING: Removing unreachable block (ram,0x00243464) */
/* WARNING: Removing unreachable block (ram,0x0024337c) */

ulonglong *
FUN_00243334(ulonglong param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4,
            ulonglong param_5)

{
  int iVar1;
  undefined1 *puVar2;
  ulonglong uVar3;
  ulonglong *puVar4;
  longlong lVar5;
  ulonglong *puVar6;
  uint uVar9;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar10;
  undefined1 local_res74f [16];
  undefined1 local_res75f [16];
  undefined1 local_res76f [16];
  undefined1 local_res77f [16];
  undefined1 local_res78f [32];
  undefined1 local_res7af [16];
  ulonglong local_res7bf;
  ulonglong local_res7cf;
  ulonglong local_res7d7;
  undefined1 local_res7df [708];
  
  *(ulonglong *)((ulonglong)(local_res7df + 0x10) | 8) = param_2;
  puVar4 = *(ulonglong **)((ulonglong)(local_res7df + 0x10) | 8);
  puVar2 = local_res7df;
  local_res7cf = param_1;
  local_res7d7 = param_2;
  _Qp_cmp(puVar2,&local_res7cf);
  if ((int)puVar2 == 3) {
    return puVar4;
  }
  puVar6 = puVar4;
  if ((param_1 & 0x7fffffffffffffff) < 0x7fff000000000000) {
    uVar10 = (param_1 & 0x7fffffffffffffff) >> 0x30;
    uVar9 = (uint)param_5;
    local_res7bf = param_1;
    if (uVar10 == 0) {
      uVar8 = param_1 << 1 | (ulonglong)puVar4 >> 0x3f;
      lVar5 = (longlong)puVar4 << 1;
      if (lVar5 == 0 && uVar8 == 0) {
        uVar10 = 0x80;
      }
      else {
        __clzdi2(param_1,param_2);
        uVar3 = uVar8;
        __clzdi2();
        uVar10 = lVar5 + 0x40;
        if (uVar8 != 0) {
          uVar10 = uVar3;
        }
      }
      uVar10 = 0xf - uVar10;
    }
    iVar1 = (int)uVar10;
    puVar6 = (ulonglong *)(param_1 >> 0x38);
    if (uVar9 < 0x80000000) {
      uVar8 = param_1 & 0x8000000000000000;
      if (0x7ffe - iVar1 < (int)uVar9) {
        if ((param_1 & 0x8000000000000000) == 0) {
          lVar5 = 0x218;
        }
        else {
          lVar5 = 0x220;
        }
        return *(ulonglong **)((longlong)&_GLOBAL_OFFSET_TABLE_ + lVar5);
      }
      if ((int)(uVar10 + param_5) < 1) {
        __ashlti3(param_1,puVar4,param_5 & 0xffffffff);
        *(ulonglong *)((ulonglong)local_res74f | 8) = (ulonglong)puVar4;
        return (ulonglong *)((ulonglong)local_res74f | 8);
      }
      if (iVar1 < 1) {
        __ashlti3(param_1,puVar4,1 - uVar10 & 0xffffffff);
        *(ulonglong **)((ulonglong)local_res75f | 8) = puVar4;
        return (ulonglong *)(param_1 & 0xffffffffffff | uVar10 + param_5 << 0x30 | uVar8);
      }
      *(ulonglong **)((ulonglong)local_res76f | 8) = puVar4;
      return (ulonglong *)((param_5 << 0x30) + param_1);
    }
    lVar5 = -param_5;
    if (uVar9 + iVar1 != 0 && -iVar1 <= (int)uVar9) {
      *(ulonglong **)((ulonglong)local_res77f | 8) = puVar4;
      return (ulonglong *)(param_1 - (lVar5 << 0x30));
    }
    if ((int)uVar9 < -0x70 - iVar1) {
      *(ulonglong *)((ulonglong)local_res78f | 8) = 0;
      return (ulonglong *)((ulonglong)local_res78f | 8);
    }
    lVar7 = 1 - (param_5 + uVar10);
    if ((int)lVar5 < (int)lVar7) {
      lVar7 = lVar5;
    }
    if (puVar4 == (ulonglong *)0x0 && param_1 == 0) {
      uVar9 = 0x80;
    }
    else {
      uVar9 = (byte)(&_LCPI114_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
      if (puVar4 != (ulonglong *)0x0) {
        uVar9 = (uint)(byte)(&_LCPI114_0)
                            [((ulonglong)puVar4 & -(longlong)puVar4) * 0x218a392cd3d5dbf >> 0x3a];
      }
    }
    uVar10 = 0;
    uVar8 = lVar7 - 1U & 0x7f;
    if (0 < iVar1) {
      uVar10 = 0x1000000000000;
    }
    uVar10 = uVar10 | param_1 & 0xffffffffffff;
    __lshrti3(param_1,param_2,uVar10,puVar4,uVar8);
    *(ulonglong *)((ulonglong)local_res7af | 8) =
         ((longlong)puVar4 + 1U >> 1 | uVar10 + ((longlong)puVar4 + 1U == 0) << 0x3f) &
         ~(ulonglong)((uVar9 & 0xff) == (uint)uVar8);
  }
  return puVar6;
}

