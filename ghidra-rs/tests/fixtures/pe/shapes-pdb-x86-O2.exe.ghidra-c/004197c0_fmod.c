
double __cdecl fmod(double param_1,double param_2)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint local_40;
  uint local_3c;
  uint local_38;
  uint local_30;
  uint uStack_2c;
  uint local_28;
  uint uStack_24;
  
  local_28 = SUB84(param_1,0);
  uStack_24 = (uint)((ulonglong)param_1 >> 0x20);
  local_30 = SUB84(param_2,0);
  uStack_2c = (uint)((ulonglong)param_2 >> 0x20);
  uVar3 = local_30 * 2;
  uVar1 = uStack_2c << 1 | local_30 >> 0x1f;
  local_38 = local_30;
  if ((uVar3 == 0 && uVar1 == 0) ||
     (uVar4 = uStack_24 >> 0x14 & 0x7ff, uVar4 == 0x7ff || NAN(param_2))) {
    return (param_1 * param_2) / (param_1 * param_2);
  }
  uVar6 = uStack_24 << 1 | local_28 >> 0x1f;
  if (uVar6 <= uVar1 && (uint)(uVar3 < local_28 * 2) <= uVar1 - uVar6) {
    if (uVar6 != uVar1 || local_28 * 2 != uVar3) {
      return param_1;
    }
    goto LAB_00419a07;
  }
  uVar3 = uStack_2c >> 0x14 & 0x7ff;
  if (uVar4 == 0) {
    uVar4 = 0;
    uVar1 = uStack_24 << 0xc | local_28 >> 0x14;
    if (-1 < (int)uVar1) {
      uVar4 = 0;
      uVar6 = local_28 << 0xc;
      do {
        uVar1 = uVar1 << 1 | uVar6 >> 0x1f;
        uVar4 = uVar4 - 1;
        uVar6 = uVar6 * 2;
      } while (-1 < (int)uVar1);
    }
    bVar2 = 1 - (char)uVar4;
    uVar6 = local_28 << (bVar2 & 0x1f);
    local_3c = uVar6;
    uVar1 = uStack_24 << (bVar2 & 0x1f) | local_28 >> 0x20 - (bVar2 & 0x1f);
    if ((bVar2 & 0x20) != 0) {
      local_3c = 0;
      uVar1 = uVar6;
    }
    if (uVar3 != 0) goto LAB_0041988d;
LAB_0041991f:
    uVar3 = 0;
    uVar6 = uStack_2c << 0xc | local_30 >> 0x14;
    if (-1 < (int)uVar6) {
      uVar3 = 0;
      uVar5 = local_30 << 0xc;
      do {
        uVar6 = uVar6 << 1 | uVar5 >> 0x1f;
        uVar3 = uVar3 - 1;
        uVar5 = uVar5 * 2;
      } while (-1 < (int)uVar6);
    }
    bVar2 = 1 - (char)uVar3;
    uVar6 = local_30 << (bVar2 & 0x1f);
    local_38 = uVar6;
    local_40 = uStack_2c << (bVar2 & 0x1f) | local_30 >> 0x20 - (bVar2 & 0x1f);
    if ((bVar2 & 0x20) != 0) {
      local_38 = 0;
      local_40 = uVar6;
    }
    if ((int)uVar3 < (int)uVar4) {
LAB_0041998d:
      do {
        uVar5 = (uVar1 - local_40) - (uint)(local_3c < local_38);
        uVar6 = local_3c;
        if ((-1 < (int)uVar5) &&
           (uVar1 = uVar5, uVar6 = local_3c - local_38, local_3c - local_38 == 0 && uVar5 == 0))
        goto LAB_00419a07;
        uVar1 = uVar1 << 1 | uVar6 >> 0x1f;
        local_3c = uVar6 * 2;
        uVar4 = uVar4 - 1;
      } while ((int)uVar3 < (int)uVar4);
      uVar4 = uVar3;
    }
  }
  else {
    uVar1 = uStack_24 & 0xfffff | 0x100000;
    local_3c = local_28;
    if (uVar3 == 0) goto LAB_0041991f;
LAB_0041988d:
    local_40 = uStack_2c & 0xfffff | 0x100000;
    if ((int)uVar3 < (int)uVar4) goto LAB_0041998d;
  }
  uVar6 = (uVar1 - local_40) - (uint)(local_3c < local_38);
  uVar3 = local_3c;
  if (((int)uVar6 < 0) ||
     (uVar1 = uVar6, uVar3 = local_3c - local_38, local_3c - local_38 != 0 || uVar6 != 0)) {
    if (uVar1 < 0x100000) {
      uVar6 = uVar1;
      do {
        uVar1 = uVar6 << 1 | uVar3 >> 0x1f;
        uVar3 = uVar3 * 2;
        uVar4 = uVar4 - 1;
        uVar5 = uVar6 & 0xfff80000;
        uVar6 = uVar1;
      } while (uVar5 == 0);
    }
    if ((int)uVar4 < 1) {
      bVar2 = 1 - (char)uVar4;
      uVar4 = 0;
      uVar6 = uVar1 >> (bVar2 & 0x1f);
      if ((bVar2 & 0x20) == 0) {
        uVar3 = uVar3 >> (bVar2 & 0x1f) | uVar1 << 0x20 - (bVar2 & 0x1f);
        uVar4 = uVar6;
      }
      else {
        uVar3 = uVar6;
      }
    }
    else {
      uVar4 = uVar4 << 0x14 | uVar1 - 0x100000;
    }
    return (double)CONCAT44(uVar4 | uStack_24 & 0x80000000,uVar3);
  }
LAB_00419a07:
  return param_1 * 0.0;
}

