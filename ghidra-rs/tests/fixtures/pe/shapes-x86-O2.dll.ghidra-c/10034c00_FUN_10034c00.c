
undefined8 __cdecl FUN_10034c00(uint param_1,uint param_2,uint param_3,uint param_4,uint *param_5)

{
  byte bVar2;
  byte bVar1;
  sbyte sVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  bool bVar10;
  
  if (param_2 < param_4 || param_2 - param_4 < (uint)(param_1 < param_3)) {
    if (param_5 == (uint *)0x0) {
      uVar8 = 0;
    }
    else {
      *param_5 = param_1;
      param_5[1] = param_2;
      uVar8 = 0;
    }
  }
  else {
    if (param_4 == 0) {
      if (param_2 < param_3) {
        uVar5 = 0x1f;
        if (param_3 != 0) {
          for (; param_3 >> uVar5 == 0; uVar5 = uVar5 - 1) {
          }
        }
        bVar1 = (byte)(uVar5 ^ 0x1f);
        if ((uVar5 ^ 0x1f) != 0) {
          param_3 = param_3 << (bVar1 & 0x1f);
          uVar5 = param_1 >> (-bVar1 & 0x1f);
          param_1 = param_1 << (bVar1 & 0x1f);
          param_2 = uVar5 | param_2 << (bVar1 & 0x1f);
        }
        uVar7 = param_3 >> 0x10;
        uVar5 = param_2 / uVar7;
        uVar8 = param_2 % uVar7;
        do {
          if ((uVar5 < 0x10000) &&
             (uVar5 * (param_3 & 0xffff) <= uVar8 * 0x10000 + (param_1 >> 0x10))) break;
          uVar8 = uVar8 + uVar7;
          uVar5 = uVar5 - 1;
        } while (uVar8 < 0x10000);
        uVar9 = (param_2 * 0x10000 + (param_1 >> 0x10)) - uVar5 * param_3;
        uVar8 = uVar9 / uVar7;
        uVar4 = uVar9 % uVar7;
        do {
          if ((uVar8 < 0x10000) &&
             (uVar8 * (param_3 & 0xffff) <= uVar4 * 0x10000 + (param_1 & 0xffff))) break;
          uVar4 = uVar4 + uVar7;
          uVar8 = uVar8 - 1;
        } while (uVar4 < 0x10000);
        uVar7 = 0;
        uVar9 = (uVar9 * 0x10000 + (param_1 & 0xffff)) - param_3 * uVar8;
      }
      else {
        uVar5 = 0x1f;
        if (param_3 != 0) {
          for (; param_3 >> uVar5 == 0; uVar5 = uVar5 - 1) {
          }
        }
        uVar7 = param_2 / param_3;
        uVar8 = param_2 % param_3;
        bVar1 = (byte)(uVar5 ^ 0x1f);
        if ((uVar5 ^ 0x1f) != 0) {
          param_3 = param_3 << (bVar1 & 0x1f);
          uVar8 = uVar8 << (bVar1 & 0x1f) | param_1 >> (-bVar1 & 0x1f);
          param_1 = param_1 << (bVar1 & 0x1f);
        }
        uVar9 = param_3 >> 0x10;
        uVar5 = uVar8 / uVar9;
        uVar4 = uVar8 % uVar9;
        do {
          if ((uVar5 < 0x10000) &&
             (uVar5 * (param_3 & 0xffff) <= uVar4 * 0x10000 + (param_1 >> 0x10))) break;
          uVar4 = uVar4 + uVar9;
          uVar5 = uVar5 - 1;
        } while (uVar4 < 0x10000);
        uVar4 = (uVar8 * 0x10000 + (param_1 >> 0x10)) - uVar5 * param_3;
        uVar8 = uVar4 / uVar9;
        uVar6 = uVar4 % uVar9;
        do {
          if ((uVar8 < 0x10000) &&
             (uVar8 * (param_3 & 0xffff) <= uVar6 * 0x10000 + (param_1 & 0xffff))) break;
          uVar6 = uVar6 + uVar9;
          uVar8 = uVar8 - 1;
        } while (uVar6 < 0x10000);
        uVar9 = (uVar4 * 0x10000 + (param_1 & 0xffff)) - param_3 * uVar8;
      }
      uVar8 = uVar5 * 0x10000 + uVar8;
      if (param_5 != (uint *)0x0) {
        *param_5 = uVar9 >> (bVar1 & 0x1f);
        param_5[1] = 0;
      }
      goto LAB_10034e8c;
    }
    uVar5 = 0x1f;
    if (param_4 != 0) {
      for (; param_4 >> uVar5 == 0; uVar5 = uVar5 - 1) {
      }
    }
    if ((uVar5 ^ 0x1f) == 0) {
      uVar7 = 0;
      uVar8 = 1;
      if (param_5 == (uint *)0x0) goto LAB_10034e8c;
      *param_5 = param_1 - param_3;
      param_5[1] = (param_2 - param_4) - (uint)(param_1 < param_3);
    }
    else {
      bVar2 = (byte)(uVar5 ^ 0x1f);
      bVar1 = -bVar2;
      uVar9 = param_3 >> (bVar1 & 0x1f) | param_4 << (bVar2 & 0x1f);
      uVar8 = param_2 >> (bVar1 & 0x1f);
      uVar7 = param_1 >> (bVar1 & 0x1f) | param_2 << (bVar2 & 0x1f);
      uVar5 = 0x1f;
      if (uVar9 != 0) {
        for (; uVar9 >> uVar5 == 0; uVar5 = uVar5 - 1) {
        }
      }
      uVar4 = 0x3f;
      if (uVar9 != 0) {
        uVar4 = uVar5;
      }
      uVar5 = (uVar4 ^ 0x1f) & 0x1f;
      if (uVar5 != 0) {
        sVar3 = (sbyte)uVar5;
        uVar9 = uVar9 << sVar3;
        uVar8 = uVar8 << sVar3 | uVar7 >> (-(char)(uVar4 ^ 0x1f) & 0x1fU);
        uVar7 = uVar7 << sVar3;
      }
      uVar4 = uVar9 >> 0x10;
      uVar5 = uVar8 / uVar4;
      uVar6 = uVar8 % uVar4;
      do {
        if ((uVar5 < 0x10000) && (uVar5 * (uVar9 & 0xffff) <= uVar6 * 0x10000 + (uVar7 >> 0x10)))
        break;
        uVar6 = uVar6 + uVar4;
        uVar5 = uVar5 - 1;
      } while (uVar6 < 0x10000);
      uVar6 = (uVar8 * 0x10000 + (uVar7 >> 0x10)) - uVar9 * uVar5;
      uVar8 = uVar6 / uVar4;
      uVar6 = uVar6 % uVar4;
      do {
        if ((uVar8 < 0x10000) && (uVar8 * (uVar9 & 0xffff) <= uVar6 * 0x10000 + (uVar7 & 0xffff)))
        break;
        uVar6 = uVar6 + uVar4;
        uVar8 = uVar8 - 1;
      } while (uVar6 < 0x10000);
      uVar8 = uVar5 * 0x10000 + uVar8;
      uVar4 = (uint)((ulonglong)param_3 * (ulonglong)uVar8 >> 0x20);
      uVar5 = (uint)((ulonglong)param_3 * (ulonglong)uVar8);
      uVar7 = (uint)((ulonglong)param_4 * (ulonglong)uVar8);
      uVar9 = uVar7 + uVar4;
      if ((((int)((ulonglong)param_4 * (ulonglong)uVar8 >> 0x20) != -(uint)CARRY4(uVar7,uVar4)) ||
          (param_2 < uVar9)) || ((uVar9 == param_2 && (param_1 < uVar5)))) {
        uVar8 = uVar8 - 1;
        bVar10 = uVar5 < param_3;
        uVar5 = uVar5 - param_3;
        uVar9 = uVar9 + (-param_4 - (uint)bVar10);
      }
      if (param_5 != (uint *)0x0) {
        *param_5 = param_1 - uVar5;
        param_5[1] = (param_2 - uVar9) - (uint)(param_1 < uVar5);
      }
    }
  }
  uVar7 = 0;
LAB_10034e8c:
  return CONCAT44(uVar7,uVar8);
}

