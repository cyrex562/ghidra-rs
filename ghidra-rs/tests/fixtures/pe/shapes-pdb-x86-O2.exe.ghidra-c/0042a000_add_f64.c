
double __cdecl add_f64(double param_1,double param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  byte bVar5;
  byte bVar4;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  float10 in_ST0;
  ulonglong in_XMM0_Qa;
  ulonglong in_XMM1_Qa;
  uint local_28;
  uint uStack_24;
  uint local_20;
  uint uStack_1c;
  
  local_20 = (uint)in_XMM0_Qa;
  uStack_1c = (uint)(in_XMM0_Qa >> 0x20);
  uStack_24 = (uint)(in_XMM1_Qa >> 0x20);
  uVar7 = uStack_1c & 0x7fffffff;
  uVar6 = uStack_24 & 0x7fffffff;
  local_28 = (uint)in_XMM1_Qa;
  if (((0x800fffff < uVar7 + 0x80100000 && (local_20 == 0) <= uVar7) &&
      (0x800fffff < uVar6 + 0x80100000 && (local_28 == 0) <= uVar6)) ||
     ((uVar7 < 0x7ff00001 && (uint)(local_20 != 0) <= 0x7ff00000 - uVar7 &&
      ((((uVar6 < 0x7ff00001 && (uint)(local_28 != 0) <= 0x7ff00000 - uVar6 &&
         (uVar7 != 0x7ff00000 || local_20 != 0)) && (uVar6 != 0x7ff00000 || local_28 != 0)) &&
       ((local_20 != 0 || (in_XMM0_Qa & 0x7fffffff00000000) != 0 &&
        (local_28 != 0 || (in_XMM1_Qa & 0x7fffffff00000000) != 0)))))))) {
    uVar11 = uStack_1c;
    uVar8 = uStack_24;
    uVar10 = local_20;
    if (uVar7 < uVar6 || uVar7 - uVar6 < (uint)(local_20 < local_28)) {
      uVar11 = uStack_24;
      uVar8 = uStack_1c;
      uVar10 = local_28;
      local_28 = local_20;
    }
    uVar7 = uVar11 & 0xfffff;
    uVar9 = uVar8 >> 0x14 & 0x7ff;
    uVar6 = uVar11 >> 0x14 & 0x7ff;
    if (uVar6 == 0) {
      iVar1 = 0x1f;
      if (uVar10 != 0) {
        for (; uVar10 >> iVar1 == 0; iVar1 = iVar1 + -1) {
        }
      }
      bVar4 = 0x3f;
      if (uVar10 != 0) {
        bVar4 = (byte)iVar1;
      }
      iVar1 = 0x1f;
      if (uVar7 != 0) {
        for (; uVar7 >> iVar1 == 0; iVar1 = iVar1 + -1) {
        }
      }
      bVar4 = (bVar4 ^ 0x1f) + 0x20;
      if (uVar7 != 0) {
        bVar4 = (byte)iVar1 ^ 0x1f;
      }
      bVar4 = bVar4 + 0x75;
      uVar6 = uVar10 >> 0x20 - (bVar4 & 0x1f);
      uVar11 = uVar10 << (bVar4 & 0x1f);
      uVar10 = uVar11;
      uVar7 = uVar7 << (bVar4 & 0x1f) | uVar6;
      if ((bVar4 & 0x20) != 0) {
        uVar10 = 0;
        uVar7 = uVar11;
      }
      uVar6 = 1 - (bVar4 & 0x7f);
    }
    uVar11 = uVar8 & 0xfffff;
    if (uVar9 == 0) {
      uVar8 = uVar8 & 0xfffff;
      iVar1 = 0x1f;
      if (local_28 != 0) {
        for (; local_28 >> iVar1 == 0; iVar1 = iVar1 + -1) {
        }
      }
      bVar4 = 0x3f;
      if (local_28 != 0) {
        bVar4 = (byte)iVar1;
      }
      iVar1 = 0x1f;
      if (uVar8 != 0) {
        for (; uVar8 >> iVar1 == 0; iVar1 = iVar1 + -1) {
        }
      }
      bVar4 = (bVar4 ^ 0x1f) + 0x20;
      if (uVar8 != 0) {
        bVar4 = (byte)iVar1 ^ 0x1f;
      }
      bVar4 = bVar4 + 0x75;
      uVar11 = local_28 >> 0x20 - (bVar4 & 0x1f);
      uVar9 = local_28 << (bVar4 & 0x1f);
      local_28 = uVar9;
      uVar11 = uVar8 << (bVar4 & 0x1f) | uVar11;
      if ((bVar4 & 0x20) != 0) {
        local_28 = 0;
        uVar11 = uVar9;
      }
      uVar9 = 1 - (bVar4 & 0x7f);
    }
    uVar8 = local_28 << 3;
    uVar11 = uVar11 << 3 | local_28 >> 0x1d | 0x800000;
    uVar6 = uVar6 - uVar9;
    if (uVar6 != 0) {
      if (uVar6 < 0x40) {
        bVar5 = (byte)uVar6;
        bVar4 = -bVar5;
        uVar2 = uVar8 << (bVar4 & 0x1f);
        uVar3 = uVar2;
        uVar9 = uVar11 << (bVar4 & 0x1f) | uVar8 >> 0x20 - (bVar4 & 0x1f);
        if ((bVar4 & 0x20) != 0) {
          uVar3 = 0;
          uVar9 = uVar2;
        }
        uVar2 = uVar11 << 0x20 - (bVar5 & 0x1f);
        uVar12 = uVar11 >> (bVar5 & 0x1f);
        uVar11 = uVar12;
        uVar8 = uVar8 >> (bVar5 & 0x1f) | uVar2;
        if ((uVar6 & 0x20) != 0) {
          uVar11 = 0;
          uVar8 = uVar12;
        }
        uVar8 = uVar8 | (uVar3 != 0 || uVar9 != 0);
      }
      else {
        uVar11 = 0;
        uVar8 = 1;
      }
    }
    uVar9 = uVar10 * 8;
    uVar6 = uVar7 << 3 | uVar10 >> 0x1d | 0x800000;
    if ((int)(uStack_24 ^ uStack_1c) < 0) {
      uVar7 = (uVar6 - uVar11) - (uint)(uVar9 < uVar8);
      if ((uVar6 != uVar11 || uVar9 != uVar8) && (uVar7 < 0x800000)) {
        iVar1 = 0x1f;
        if (uVar7 != 0) {
          for (; uVar7 >> iVar1 == 0; iVar1 = iVar1 + -1) {
          }
        }
        iVar1 = 0x1f;
        if (uVar9 - uVar8 != 0) {
          for (; uVar9 - uVar8 >> iVar1 == 0; iVar1 = iVar1 + -1) {
          }
        }
      }
    }
  }
  return (double)in_ST0;
}

