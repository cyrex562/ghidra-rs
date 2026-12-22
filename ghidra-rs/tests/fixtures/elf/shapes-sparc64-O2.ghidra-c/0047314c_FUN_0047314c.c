
/* WARNING: Removing unreachable block (ram,0x00473448) */
/* WARNING: Removing unreachable block (ram,0x0047314c) */
/* WARNING: Removing unreachable block (ram,0x00473324) */
/* WARNING: Removing unreachable block (ram,0x0047329c) */
/* WARNING: Removing unreachable block (ram,0x00473558) */
/* WARNING: Removing unreachable block (ram,0x004732f0) */
/* WARNING: Removing unreachable block (ram,0x00473258) */
/* WARNING: Removing unreachable block (ram,0x0047328c) */

undefined ** FUN_0047314c(ulonglong param_1,ulonglong param_2)

{
  byte bVar1;
  undefined **ppuVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined **ppuVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong local_res7ef;
  
  uVar6 = param_1 & 0x7fffffffffffffff;
  uVar9 = param_2 & 0x7fffffffffffffff;
  if ((uVar6 + 0x8010000000000000 < 0x8010000000000001) ||
     (uVar9 + 0x8010000000000000 < 0x8010000000000001)) {
    if (0x7ff0000000000000 < uVar6) {
      return (undefined **)(param_1 | 0x8000000000000);
    }
    if (0x7ff0000000000000 < uVar9) {
      return (undefined **)(param_2 | 0x8000000000000);
    }
    if (uVar6 == 0x7ff0000000000000) {
      return (undefined **)0x8000000000000000;
    }
    if (uVar9 == 0x7ff0000000000000) {
      return &_GLOBAL_OFFSET_TABLE_;
    }
    if (uVar6 == 0) {
      if (uVar9 == 0) {
        return (undefined **)(param_2 & param_1);
      }
      return &_GLOBAL_OFFSET_TABLE_;
    }
    if (uVar9 == 0) {
      return &_GLOBAL_OFFSET_TABLE_;
    }
  }
  uVar3 = param_1;
  uVar8 = param_2;
  if (uVar6 < uVar9) {
    uVar3 = param_2;
    uVar8 = param_1;
  }
  uVar6 = uVar3 >> 0x34 & 0x7ff;
  uVar4 = uVar8 >> 0x34 & 0x7ff;
  uVar9 = uVar3 & 0xfffffffffffff;
  local_res7ef = param_1;
  if ((int)uVar6 == 0) {
    if (uVar9 == 0) {
      uVar6 = 0x40;
    }
    else {
      uVar6 = uVar9;
      __clzdi2();
    }
    uVar6 = uVar6 + 0x75 & 0x7f;
    uVar9 = uVar9 << ((byte)uVar6 & 0x3f);
    uVar6 = 1 - uVar6;
  }
  uVar7 = uVar8 & 0xfffffffffffff;
  if ((int)uVar4 == 0) {
    uVar7 = uVar8 & 0xfffffffffffff;
    if (uVar7 == 0) {
      uVar8 = 0x40;
    }
    else {
      uVar8 = uVar7;
      __clzdi2();
    }
    uVar4 = uVar8 + 0x75 & 0x7f;
    uVar7 = uVar7 << ((byte)uVar4 & 0x3f);
    uVar4 = 1 - uVar4;
  }
  ppuVar2 = (undefined **)(uVar7 << 3 | 0x80000000000000);
  if ((int)uVar6 == (int)uVar4) {
LAB_004733b4:
    if (-1 < (longlong)(param_2 ^ param_1)) goto LAB_004733c4;
LAB_0047340c:
    ppuVar5 = (undefined **)(uVar9 << 3 | 0x80000000000000);
    if (ppuVar5 == ppuVar2) {
      fzerod();
      return ppuVar5;
    }
    uVar9 = (longlong)ppuVar5 - (longlong)ppuVar2;
    if (uVar9 < 0x80000000000000) {
      uVar8 = uVar9;
      __clzdi2();
      uVar9 = uVar9 << ((byte)(uVar8 - 8) & 0x3f);
      uVar6 = uVar6 - (uVar8 - 8);
      goto LAB_00473494;
    }
  }
  else {
    if ((uint)(uVar6 - uVar4) < 0x40) {
      bVar1 = (byte)(uVar6 - uVar4);
      ppuVar2 = (undefined **)
                ((ulonglong)ppuVar2 >> (bVar1 & 0x3f) |
                (ulonglong)((longlong)ppuVar2 << (-bVar1 & 0x3f) != 0));
      goto LAB_004733b4;
    }
    ppuVar2 = (undefined **)0x1;
    if (0x7fffffffffffffff < (param_2 ^ param_1)) goto LAB_0047340c;
LAB_004733c4:
    uVar9 = (longlong)ppuVar2 + (uVar9 << 3 | 0x80000000000000);
    if ((uVar9 & 0x100000000000000) != 0) {
      uVar9 = uVar9 >> 1 | (ulonglong)ppuVar2 & 1;
      uVar6 = uVar6 + 1;
    }
  }
  if (0x7fe < (int)uVar6) {
    return (undefined **)(uVar3 & 0x8000000000000000 | 0x7ff0000000000000);
  }
LAB_00473494:
  if ((int)uVar6 < 1) {
    return (undefined **)(uVar9 >> (4U - (char)uVar6 & 0x3f) | uVar3 & 0x8000000000000000);
  }
  uVar8 = (uVar6 << 0x34 | uVar9 >> 3 & 0xfffffffffffff | uVar3 & 0x8000000000000000) +
          (ulonglong)(4 < (uVar9 & 7));
  uVar6 = 0;
  if ((uVar9 & 7) == 4) {
    uVar6 = uVar8 & 1;
  }
  return (undefined **)(uVar6 + uVar8);
}

