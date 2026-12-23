
/* WARNING: Removing unreachable block (ram,0x00435040) */

ulong64 __cdecl __udivmoddi4(ulong64 param_1,ulong64 param_2,ulong64 *param_3)

{
  longlong lVar1;
  byte bVar3;
  byte bVar2;
  int iVar4;
  sbyte sVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  bool bVar12;
  
  if (param_1._4_4_ < param_2._4_4_ ||
      param_1._4_4_ - param_2._4_4_ < (uint)((uint)param_1 < (uint)param_2)) {
    if (param_3 == (ulong64 *)0x0) {
      uVar10 = 0;
    }
    else {
      *param_3 = param_1;
      uVar10 = 0;
    }
  }
  else {
    if (param_2._4_4_ == 0) {
      if (param_1._4_4_ < (uint)param_2) {
        uVar7 = 0x1f;
        if ((uint)param_2 != 0) {
          for (; (uint)param_2 >> uVar7 == 0; uVar7 = uVar7 - 1) {
          }
        }
        bVar2 = (byte)(uVar7 ^ 0x1f);
        if ((uVar7 ^ 0x1f) != 0) {
          param_2._0_4_ = (uint)param_2 << (bVar2 & 0x1f);
          param_1 = CONCAT44((uint)param_1 >> (-bVar2 & 0x1f) | param_1._4_4_ << (bVar2 & 0x1f),
                             (uint)param_1 << (bVar2 & 0x1f));
        }
        uVar9 = (uint)(param_1 >> 0x20);
        uVar6 = (uint)param_2 >> 0x10;
        uVar7 = uVar9 / uVar6;
        uVar8 = uVar9 % uVar6;
        uVar10 = (uint)param_1 >> 0x10;
        uVar11 = (uint)param_1 & 0xffff;
        do {
          if ((uVar7 < 0x10000) && (uVar7 * ((uint)param_2 & 0xffff) <= uVar8 * 0x10000 + uVar10))
          break;
          uVar8 = uVar8 + uVar6;
          uVar7 = uVar7 - 1;
        } while (uVar8 < 0x10000);
        uVar8 = (uVar9 * 0x10000 + uVar10) - uVar7 * (uint)param_2;
        uVar10 = uVar8 / uVar6;
        uVar9 = uVar8 % uVar6;
        do {
          if ((uVar10 < 0x10000) && (uVar10 * ((uint)param_2 & 0xffff) <= uVar9 * 0x10000 + uVar11))
          break;
          uVar9 = uVar9 + uVar6;
          uVar10 = uVar10 - 1;
        } while (uVar9 < 0x10000);
        uVar9 = 0;
        uVar11 = (uVar8 * 0x10000 + uVar11) - (uint)param_2 * uVar10;
      }
      else {
        uVar7 = 0x1f;
        if ((uint)param_2 != 0) {
          for (; (uint)param_2 >> uVar7 == 0; uVar7 = uVar7 - 1) {
          }
        }
        uVar9 = param_1._4_4_ / (uint)param_2;
        uVar10 = param_1._4_4_ % (uint)param_2;
        bVar2 = (byte)(uVar7 ^ 0x1f);
        if ((uVar7 ^ 0x1f) != 0) {
          param_2._0_4_ = (uint)param_2 << (bVar2 & 0x1f);
          uVar10 = uVar10 << (bVar2 & 0x1f) | (uint)param_1 >> (-bVar2 & 0x1f);
          param_1._0_4_ = (uint)param_1 << (bVar2 & 0x1f);
        }
        uVar11 = (uint)param_2 >> 0x10;
        uVar7 = uVar10 / uVar11;
        uVar6 = uVar10 % uVar11;
        do {
          if ((uVar7 < 0x10000) &&
             (uVar7 * ((uint)param_2 & 0xffff) <= uVar6 * 0x10000 + ((uint)param_1 >> 0x10))) break;
          uVar6 = uVar6 + uVar11;
          uVar7 = uVar7 - 1;
        } while (uVar6 < 0x10000);
        uVar6 = (uVar10 * 0x10000 + ((uint)param_1 >> 0x10)) - uVar7 * (uint)param_2;
        uVar10 = uVar6 / uVar11;
        uVar8 = uVar6 % uVar11;
        do {
          if ((uVar10 < 0x10000) &&
             (uVar10 * ((uint)param_2 & 0xffff) <= uVar8 * 0x10000 + ((uint)param_1 & 0xffff)))
          break;
          uVar8 = uVar8 + uVar11;
          uVar10 = uVar10 - 1;
        } while (uVar8 < 0x10000);
        uVar11 = (uVar6 * 0x10000 + ((uint)param_1 & 0xffff)) - (uint)param_2 * uVar10;
      }
      uVar10 = uVar7 * 0x10000 + uVar10;
      if (param_3 != (ulong64 *)0x0) {
        *(uint *)param_3 = uVar11 >> (bVar2 & 0x1f);
        *(undefined4 *)((int)param_3 + 4) = 0;
      }
      goto LAB_0043516c;
    }
    uVar7 = 0x1f;
    if (param_2._4_4_ != 0) {
      for (; param_2._4_4_ >> uVar7 == 0; uVar7 = uVar7 - 1) {
      }
    }
    if ((uVar7 ^ 0x1f) == 0) {
      uVar9 = 0;
      uVar10 = 1;
      if (param_3 == (ulong64 *)0x0) goto LAB_0043516c;
      *param_3 = param_1 - param_2;
    }
    else {
      bVar3 = (byte)(uVar7 ^ 0x1f);
      bVar2 = -bVar3;
      uVar11 = (uint)param_2 >> (bVar2 & 0x1f) | param_2._4_4_ << (bVar3 & 0x1f);
      uVar10 = param_1._4_4_ >> (bVar2 & 0x1f);
      uVar9 = (uint)param_1 >> (bVar2 & 0x1f) | param_1._4_4_ << (bVar3 & 0x1f);
      uVar7 = 0x1f;
      if (uVar11 != 0) {
        for (; uVar11 >> uVar7 == 0; uVar7 = uVar7 - 1) {
        }
      }
      uVar6 = 0x3f;
      if (uVar11 != 0) {
        uVar6 = uVar7;
      }
      uVar7 = (uVar6 ^ 0x1f) & 0x1f;
      if (uVar7 != 0) {
        sVar5 = (sbyte)uVar7;
        uVar11 = uVar11 << sVar5;
        uVar10 = uVar10 << sVar5 | uVar9 >> (-(char)(uVar6 ^ 0x1f) & 0x1fU);
        uVar9 = uVar9 << sVar5;
      }
      uVar6 = uVar11 >> 0x10;
      uVar7 = uVar10 / uVar6;
      uVar8 = uVar10 % uVar6;
      do {
        if ((uVar7 < 0x10000) && (uVar7 * (uVar11 & 0xffff) <= uVar8 * 0x10000 + (uVar9 >> 0x10)))
        break;
        uVar8 = uVar8 + uVar6;
        uVar7 = uVar7 - 1;
      } while (uVar8 < 0x10000);
      uVar8 = (uVar10 * 0x10000 + (uVar9 >> 0x10)) - uVar11 * uVar7;
      uVar10 = uVar8 / uVar6;
      uVar8 = uVar8 % uVar6;
      do {
        if ((uVar10 < 0x10000) && (uVar10 * (uVar11 & 0xffff) <= uVar8 * 0x10000 + (uVar9 & 0xffff))
           ) break;
        uVar8 = uVar8 + uVar6;
        uVar10 = uVar10 - 1;
      } while (uVar8 < 0x10000);
      uVar10 = uVar7 * 0x10000 + uVar10;
      lVar1 = (param_2 & 0xffffffff) * (ulonglong)uVar10;
      uVar11 = (uint)((ulonglong)lVar1 >> 0x20);
      uVar7 = (uint)lVar1;
      uVar9 = (uint)((ulonglong)param_2._4_4_ * (ulonglong)uVar10);
      iVar4 = uVar9 + uVar11;
      if (((int)((ulonglong)param_2._4_4_ * (ulonglong)uVar10 >> 0x20) !=
           -(uint)CARRY4(uVar9,uVar11)) || (param_1 < CONCAT44(iVar4,uVar7))) {
        uVar10 = uVar10 - 1;
        bVar12 = uVar7 < (uint)param_2;
        uVar7 = uVar7 - (uint)param_2;
        iVar4 = iVar4 + (-param_2._4_4_ - (uint)bVar12);
      }
      if (param_3 != (ulong64 *)0x0) {
        *param_3 = param_1 - CONCAT44(iVar4,uVar7);
      }
    }
  }
  uVar9 = 0;
LAB_0043516c:
  return CONCAT44(uVar9,uVar10);
}

