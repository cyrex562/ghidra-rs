
ulonglong FUN_140027000(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4,
                       ulonglong *param_5)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  ulonglong uVar5;
  sbyte sVar6;
  byte bVar7;
  byte bVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  bool bVar14;
  
  if (param_2 < param_4 || param_2 - param_4 < (ulonglong)(param_1 < param_3)) {
    if (param_5 != (ulonglong *)0x0) {
      *param_5 = param_1;
      param_5[1] = param_2;
    }
    uVar10 = 0;
  }
  else if (param_4 == 0) {
    if (param_2 < param_3) {
      uVar10 = 0x3f;
      if (param_3 != 0) {
        for (; param_3 >> uVar10 == 0; uVar10 = uVar10 - 1) {
        }
      }
      bVar7 = (byte)(uVar10 ^ 0x3f);
      if ((uVar10 ^ 0x3f) != 0) {
        param_3 = param_3 << (bVar7 & 0x3f);
        param_2 = param_1 >> (-bVar7 & 0x3f) | param_2 << (bVar7 & 0x3f);
        param_1 = param_1 << (bVar7 & 0x3f);
      }
      uVar11 = param_3 >> 0x20;
      if (param_2 >> 0x20 == 0) {
        uVar12 = (param_2 & 0xffffffff) / uVar11;
        uVar10 = (param_2 & 0xffffffff) % uVar11;
      }
      else {
        uVar12 = param_2 / uVar11;
        uVar10 = param_2 % uVar11;
      }
      do {
        if ((uVar12 >> 0x20 == 0) &&
           (uVar12 * (param_3 & 0xffffffff) <= (uVar10 << 0x20 | param_1 >> 0x20))) break;
        uVar12 = uVar12 - 1;
        uVar10 = uVar10 + uVar11;
      } while (uVar10 >> 0x20 == 0);
      uVar13 = (param_2 << 0x20 | param_1 >> 0x20) - uVar12 * param_3;
      if (uVar13 >> 0x20 == 0) {
        uVar10 = (uVar13 & 0xffffffff) / uVar11;
        uVar9 = (uVar13 & 0xffffffff) % uVar11;
      }
      else {
        uVar10 = uVar13 / uVar11;
        uVar9 = uVar13 % uVar11;
      }
      do {
        if ((uVar10 >> 0x20 == 0) &&
           (uVar10 * (param_3 & 0xffffffff) <= (uVar9 << 0x20 | param_1 & 0xffffffff))) break;
        uVar10 = uVar10 - 1;
        uVar9 = uVar9 + uVar11;
      } while (uVar9 >> 0x20 == 0);
      uVar11 = (uVar13 << 0x20 | param_1 & 0xffffffff) - param_3 * uVar10 >> (bVar7 & 0x3f);
      uVar10 = (uVar12 << 0x20) + uVar10;
    }
    else {
      if ((param_2 | param_3) >> 0x20 == 0) {
        uVar11 = (param_2 & 0xffffffff) % (param_3 & 0xffffffff);
        uVar10 = 0x3f;
        if (param_3 != 0) {
          for (; param_3 >> uVar10 == 0; uVar10 = uVar10 - 1) {
          }
        }
      }
      else {
        uVar11 = param_2 % param_3;
        uVar10 = 0x3f;
        if (param_3 != 0) {
          for (; param_3 >> uVar10 == 0; uVar10 = uVar10 - 1) {
          }
        }
      }
      bVar7 = (byte)(uVar10 ^ 0x3f);
      if ((uVar10 ^ 0x3f) != 0) {
        param_3 = param_3 << (bVar7 & 0x3f);
        uVar11 = uVar11 << (bVar7 & 0x3f) | param_1 >> (-bVar7 & 0x3f);
        param_1 = param_1 << (bVar7 & 0x3f);
      }
      uVar12 = param_3 >> 0x20;
      if (uVar11 >> 0x20 == 0) {
        uVar13 = (uVar11 & 0xffffffff) / uVar12;
        uVar10 = (uVar11 & 0xffffffff) % uVar12;
      }
      else {
        uVar13 = uVar11 / uVar12;
        uVar10 = uVar11 % uVar12;
      }
      do {
        if ((uVar13 >> 0x20 == 0) &&
           (uVar13 * (param_3 & 0xffffffff) <= (uVar10 << 0x20 | param_1 >> 0x20))) break;
        uVar13 = uVar13 - 1;
        uVar10 = uVar10 + uVar12;
      } while (uVar10 >> 0x20 == 0);
      uVar9 = (uVar11 << 0x20 | param_1 >> 0x20) - uVar13 * param_3;
      uVar11 = uVar9;
      if (uVar9 >> 0x20 == 0) {
        uVar11 = uVar9 & 0xffffffff;
      }
      uVar10 = uVar11 / uVar12;
      uVar11 = uVar11 % uVar12;
      do {
        if ((uVar10 >> 0x20 == 0) &&
           (uVar10 * (param_3 & 0xffffffff) <= (uVar11 << 0x20 | param_1 & 0xffffffff))) break;
        uVar10 = uVar10 - 1;
        uVar11 = uVar11 + uVar12;
      } while (uVar11 >> 0x20 == 0);
      uVar11 = (uVar9 << 0x20 | param_1 & 0xffffffff) - param_3 * uVar10 >> (bVar7 & 0x3f);
      uVar10 = (uVar13 << 0x20) + uVar10;
    }
    if (param_5 != (ulonglong *)0x0) {
      *param_5 = uVar11;
      param_5[1] = 0;
    }
  }
  else {
    uVar10 = 0x3f;
    if (param_4 != 0) {
      for (; param_4 >> uVar10 == 0; uVar10 = uVar10 - 1) {
      }
    }
    if ((uVar10 ^ 0x3f) == 0) {
      uVar10 = 1;
      if (param_5 != (ulonglong *)0x0) {
        *param_5 = param_1 - param_3;
        param_5[1] = (param_2 - param_4) - (ulonglong)(param_1 < param_3);
      }
    }
    else {
      bVar7 = (byte)(uVar10 ^ 0x3f);
      bVar8 = -bVar7;
      uVar11 = param_2 >> (bVar8 & 0x3f);
      uVar13 = param_3 >> (bVar8 & 0x3f) | param_4 << (bVar7 & 0x3f);
      uVar12 = param_1 >> (bVar8 & 0x3f) | param_2 << (bVar7 & 0x3f);
      uVar10 = 0x3f;
      if (uVar13 != 0) {
        for (; uVar13 >> uVar10 == 0; uVar10 = uVar10 - 1) {
        }
      }
      uVar9 = (uVar10 ^ 0x3f) & 0x3f;
      if (uVar9 != 0) {
        sVar6 = (sbyte)uVar9;
        uVar13 = uVar13 << sVar6;
        uVar11 = uVar11 << sVar6 | uVar12 >> (-(char)(uVar10 ^ 0x3f) & 0x3fU);
        uVar12 = uVar12 << sVar6;
      }
      uVar9 = uVar13 >> 0x20;
      if (uVar11 >> 0x20 == 0) {
        uVar5 = (uVar11 & 0xffffffff) / uVar9;
        uVar10 = (uVar11 & 0xffffffff) % uVar9;
      }
      else {
        uVar5 = uVar11 / uVar9;
        uVar10 = uVar11 % uVar9;
      }
      do {
        if ((uVar5 >> 0x20 == 0) &&
           (uVar5 * (uVar13 & 0xffffffff) <= (uVar10 << 0x20 | uVar12 >> 0x20))) break;
        uVar5 = uVar5 - 1;
        uVar10 = uVar10 + uVar9;
      } while (uVar10 >> 0x20 == 0);
      uVar11 = (uVar11 << 0x20 | uVar12 >> 0x20) - uVar13 * uVar5;
      if (uVar11 >> 0x20 == 0) {
        uVar10 = (uVar11 & 0xffffffff) / uVar9;
        uVar11 = (uVar11 & 0xffffffff) % uVar9;
      }
      else {
        uVar10 = uVar11 / uVar9;
        uVar11 = uVar11 % uVar9;
      }
      do {
        if ((uVar10 >> 0x20 == 0) &&
           (uVar10 * (uVar13 & 0xffffffff) <= (uVar11 << 0x20 | uVar12 & 0xffffffff))) break;
        uVar10 = uVar10 - 1;
        uVar11 = uVar11 + uVar9;
      } while (uVar11 >> 0x20 == 0);
      uVar10 = (uVar5 << 0x20) + uVar10;
      auVar1._8_8_ = 0;
      auVar1._0_8_ = param_3;
      auVar3._8_8_ = 0;
      auVar3._0_8_ = uVar10;
      uVar9 = SUB168(auVar1 * auVar3,8);
      uVar11 = SUB168(auVar1 * auVar3,0);
      auVar2._8_8_ = 0;
      auVar2._0_8_ = param_4;
      auVar4._8_8_ = 0;
      auVar4._0_8_ = uVar10;
      uVar12 = SUB168(auVar2 * auVar4,0);
      uVar13 = uVar12 + uVar9;
      if (((SUB168(auVar2 * auVar4,8) != -(ulonglong)CARRY8(uVar12,uVar9)) || (param_2 < uVar13)) ||
         ((uVar13 == param_2 && (param_1 < uVar11)))) {
        uVar10 = uVar10 - 1;
        bVar14 = uVar11 < param_3;
        uVar11 = uVar11 - param_3;
        uVar13 = uVar13 + (-param_4 - (ulonglong)bVar14);
      }
      if (param_5 != (ulonglong *)0x0) {
        *param_5 = param_1 - uVar11;
        param_5[1] = (param_2 - uVar13) - (ulonglong)(param_1 < uVar11);
      }
    }
  }
  return uVar10;
}

