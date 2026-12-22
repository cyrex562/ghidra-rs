
/* WARNING: Removing unreachable block (ram,0x0046e5b0) */
/* WARNING: Removing unreachable block (ram,0x0046e5c8) */
/* WARNING: Removing unreachable block (ram,0x0046e614) */
/* WARNING: Removing unreachable block (ram,0x0046e554) */
/* WARNING: Removing unreachable block (ram,0x0046e5fc) */
/* WARNING: Removing unreachable block (ram,0x0046e5bc) */
/* WARNING: Removing unreachable block (ram,0x0046e5a4) */
/* WARNING: Removing unreachable block (ram,0x0046e59c) */

ulonglong __powihf2(undefined8 param_1,ulonglong param_2,uint param_3)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  float fVar4;
  float fVar5;
  
  fVar4 = (float)((ulonglong)param_1 >> 0x20);
  uVar2 = param_2;
  uVar1 = param_3;
  if ((param_3 & 1) == 0) {
    uVar2 = 0x3c00;
  }
  while (uVar3 = uVar2, 2 < uVar1 + 1) {
    uVar1 = (int)uVar1 / 2;
    param_2 = param_2 & 0xffffffff;
    __gnu_h2f_ieee(param_2);
    __gnu_f2h_ieee(fVar4 * fVar4);
    __gnu_h2f_ieee();
    uVar2 = uVar3 & 0xffffffff;
    fVar5 = fVar4;
    __gnu_h2f_ieee(uVar2);
    __gnu_f2h_ieee(fVar5 * fVar4);
    fVar4 = fVar5;
    if ((uVar1 & 1) == 0) {
      uVar2 = uVar3;
    }
  }
  if (param_3 < 0x80000000) {
    return uVar3;
  }
  uVar3 = uVar3 & 0xffffffff;
  __gnu_h2f_ieee(uVar3);
  __gnu_f2h_ieee(1.0 / fVar4);
  return uVar3;
}

