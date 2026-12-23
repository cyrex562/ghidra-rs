
uint FUN_10014032(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  double in_d0;
  double dVar9;
  
  uVar3 = param_2 << 1 | param_1 >> 0x1f;
  if ((uVar3 == 0 && (param_1 & 0x7fffffff) == 0) ||
     (NAN((double)CONCAT44(param_2,param_1)) || NAN((double)CONCAT44(param_2,param_1)))) {
LAB_100140d2:
    dVar9 = in_d0 * (double)CONCAT44(param_2,param_1);
    return SUB84(dVar9 / dVar9,0);
  }
  uVar6 = (uint)((ulonglong)in_d0 >> 0x20);
  uVar1 = SUB84(in_d0,0);
  uVar2 = (uVar6 & 0x7fffffff) >> 0x14;
  if (uVar2 == 0x7ff) goto LAB_100140d2;
  uVar4 = uVar6 << 1 | uVar1 >> 0x1f;
  if (uVar4 < uVar3 || uVar3 - uVar4 < (uint)(uVar1 << 1 <= param_1 << 1)) {
    if (((uVar1 ^ param_1) & 0x7fffffff) == 0 && uVar4 == uVar3) {
      in_d0 = in_d0 * 0.0;
    }
    return SUB84(in_d0,0);
  }
  uVar3 = (param_2 & 0x7fffffff) >> 0x14;
  if (uVar2 == 0) {
    uVar4 = uVar6 << 0xc | uVar1 >> 0x14;
    if ((int)uVar4 < 0) {
      uVar2 = 0;
    }
    else {
      uVar5 = uVar1 << 0xc;
      uVar2 = 0;
      do {
        uVar2 = uVar2 - 1;
        uVar4 = uVar4 << 1 | uVar5 >> 0x1f;
        uVar5 = uVar5 << 1;
      } while (uVar4 < 0x80000000);
    }
    uVar4 = 1 - uVar2;
    uVar6 = uVar6 << (uVar4 & 0xff) | uVar1 >> (0x20 - uVar4 & 0xff);
    uVar5 = -uVar2 - 0x1f;
    if (-1 < (int)uVar5) {
      uVar6 = uVar1 << (uVar5 & 0xff);
    }
    uVar1 = uVar1 << (uVar4 & 0xff);
    if (-1 < (int)uVar5) {
      uVar1 = 0;
    }
    if (uVar3 == 0) goto LAB_10014174;
LAB_1001408c:
    uVar7 = param_2 & 0xfffff | 0x100000;
    uVar4 = uVar2;
    if ((int)uVar2 <= (int)uVar3) goto LAB_10014098;
LAB_100141d2:
    do {
      uVar4 = uVar3;
      uVar3 = (uVar6 - uVar7) - (uint)(uVar1 < param_1);
      if (-1 < (int)uVar3) {
        if (uVar1 - param_1 == 0 && uVar3 == 0) goto LAB_10014210;
        uVar1 = uVar1 - param_1;
        uVar6 = uVar3;
      }
      uVar2 = uVar2 - 1;
      uVar6 = uVar6 << 1 | uVar1 >> 0x1f;
      uVar1 = uVar1 * 2;
      uVar3 = uVar4;
    } while ((int)uVar4 < (int)uVar2);
    uVar3 = uVar1 - param_1;
    uVar2 = (uVar6 - uVar7) - (uint)(uVar1 < param_1);
    if ((int)uVar2 < 0) goto joined_r0x1001420a;
  }
  else {
    uVar6 = uVar6 & 0xfffff | 0x100000;
    if (uVar3 != 0) goto LAB_1001408c;
LAB_10014174:
    uVar4 = param_2 << 0xc | param_1 >> 0x14;
    if ((int)uVar4 < 0) {
      uVar3 = 0;
    }
    else {
      uVar5 = param_1 << 0xc;
      uVar3 = 0;
      do {
        uVar3 = uVar3 - 1;
        uVar4 = uVar4 << 1 | uVar5 >> 0x1f;
        uVar5 = uVar5 << 1;
      } while (uVar4 < 0x80000000);
    }
    uVar4 = 1 - uVar3;
    uVar7 = param_2 << (uVar4 & 0xff) | param_1 >> (0x20 - uVar4 & 0xff);
    uVar5 = -uVar3 - 0x1f;
    if (-1 < (int)uVar5) {
      uVar7 = param_1 << (uVar5 & 0xff);
    }
    param_1 = param_1 << (uVar4 & 0xff);
    if (-1 < (int)uVar5) {
      param_1 = 0;
    }
    uVar4 = uVar2;
    if ((int)uVar3 < (int)uVar2) goto LAB_100141d2;
LAB_10014098:
    uVar3 = uVar1 - param_1;
    uVar2 = (uVar6 - uVar7) - (uint)(uVar1 < param_1);
    if (0x7fffffff < uVar2) goto joined_r0x1001420a;
  }
  uVar1 = uVar3;
  uVar6 = uVar2;
  if (uVar3 == 0 && uVar2 == 0) {
LAB_10014210:
    return SUB84(in_d0 * 0.0,0);
  }
joined_r0x1001420a:
  uVar3 = uVar6;
  if (uVar6 >> 0x14 == 0) {
    do {
      uVar6 = uVar3 << 1 | uVar1 >> 0x1f;
      uVar4 = uVar4 - 1;
      uVar1 = uVar1 << 1;
      bVar8 = uVar3 < 0x80000;
      uVar3 = uVar6;
    } while (bVar8);
  }
  if ((int)uVar4 < 1) {
    uVar1 = uVar1 >> (1 - uVar4 & 0xff) | uVar6 << (0x20 - (1 - uVar4) & 0xff);
    if (-1 < (int)(-uVar4 - 0x1f)) {
      uVar1 = uVar6 >> (-uVar4 - 0x1f & 0xff);
    }
  }
  return uVar1;
}

