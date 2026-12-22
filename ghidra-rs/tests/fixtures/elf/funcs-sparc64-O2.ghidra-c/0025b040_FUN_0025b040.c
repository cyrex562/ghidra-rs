
/* WARNING: Removing unreachable block (ram,0x0025b040) */
/* WARNING: Removing unreachable block (ram,0x0025b240) */
/* WARNING: Removing unreachable block (ram,0x0025b108) */
/* WARNING: Removing unreachable block (ram,0x0025b260) */
/* WARNING: Removing unreachable block (ram,0x0025b0f0) */

ulonglong FUN_0025b040(uint param_1,float param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  int iVar7;
  ulonglong uVar8;
  
  uVar2 = (ulonglong)param_1;
  uVar8 = (ulonglong)(uint)param_2;
  if (((int)param_2 * 2 == 0) || ((char)(NAN(param_2) * '\x03') == '\x03')) {
    return uVar2;
  }
  uVar3 = (ulonglong)(param_1 >> 0x17) & 0xff;
  if ((int)uVar3 == 0xff) {
    return uVar2;
  }
  if (param_1 * 2 < (uint)((int)param_2 * 2) || param_1 * 2 + (int)param_2 * -2 == 0) {
    fzeros();
    return uVar2;
  }
  uVar6 = (ulonglong)((uint)param_2 >> 0x17) & 0xff;
  iVar7 = (int)uVar6;
  if ((int)uVar3 == 0) {
    lVar1 = uVar2 * 0x200;
    if ((int)lVar1 < 0) {
      uVar3 = 0;
    }
    else {
      uVar3 = 0;
      do {
        lVar1 = lVar1 * 2;
        uVar3 = uVar3 - 1;
      } while ((uint)lVar1 < 0x80000000);
    }
    uVar4 = uVar2 << (1U - (char)uVar3 & 0x1f);
    if (iVar7 != 0) goto LAB_0025b0c0;
LAB_0025b154:
    lVar1 = uVar8 * 0x200;
    if ((int)lVar1 < 0) {
      uVar6 = 0;
    }
    else {
      uVar6 = 0;
      do {
        lVar1 = lVar1 * 2;
        uVar6 = uVar6 - 1;
      } while ((uint)lVar1 < 0x80000000);
    }
    uVar8 = uVar8 << (1U - (char)uVar6 & 0x1f);
    if ((int)uVar6 < (int)uVar3) {
LAB_0025b1b0:
      do {
        uVar5 = (uint)(uVar4 - uVar8);
        if ((uVar5 < 0x80000000) && (uVar4 = uVar4 - uVar8, uVar5 == 0)) goto LAB_0025b238;
        uVar3 = uVar3 - 1;
        uVar4 = uVar4 * 2;
      } while ((int)uVar6 < (int)uVar3);
      uVar8 = uVar4 - uVar8;
      uVar5 = (uint)uVar8;
      uVar3 = uVar6;
      goto joined_r0x0025b1e0;
    }
  }
  else {
    uVar4 = uVar2 & 0xffffffff007fffff | 0x800000;
    if (iVar7 == 0) goto LAB_0025b154;
LAB_0025b0c0:
    uVar8 = uVar8 & 0xffffffff007fffff | 0x800000;
    if (iVar7 < (int)uVar3) goto LAB_0025b1b0;
  }
  uVar8 = uVar4 - uVar8;
  uVar5 = (uint)uVar8;
joined_r0x0025b1e0:
  if ((0x7fffffff < uVar5) || (uVar4 = uVar8, (int)uVar8 != 0)) {
    if ((uint)uVar4 < 0x800000) {
      do {
        uVar5 = (uint)uVar4;
        uVar4 = uVar4 << 1;
        uVar3 = uVar3 - 1;
      } while (uVar5 < 0x400000);
    }
    if ((int)uVar3 < 1) {
      uVar8 = (uVar4 & 0xffffffff) >> (1U - (char)uVar3 & 0x1f);
    }
    else {
      uVar8 = uVar4 + 0xff800000 | uVar3 << 0x17;
    }
    return uVar8 | uVar2 & 0x80000000;
  }
LAB_0025b238:
  fzeros();
  return uVar2;
}

