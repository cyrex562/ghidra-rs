
/* WARNING: Removing unreachable block (ram,0x0044c75c) */
/* WARNING: Removing unreachable block (ram,0x0044c6e4) */
/* WARNING: Removing unreachable block (ram,0x0044c6fc) */
/* WARNING: Removing unreachable block (ram,0x0044c5d0) */
/* WARNING: Removing unreachable block (ram,0x0044c6f0) */
/* WARNING: Removing unreachable block (ram,0x0044c774) */
/* WARNING: Removing unreachable block (ram,0x0044c714) */

ulonglong __sqrth(undefined8 param_1,ulonglong param_2)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  float fVar7;
  float fVar8;
  
  fVar7 = (float)((ulonglong)param_1 >> 0x20);
  uVar4 = (param_2 & 0xfc00) >> 10;
  uVar2 = param_2;
  if ((int)uVar4 - 0x1fU < 0xffffffe2) {
    uVar2 = param_2 & 0xffffffff;
    __gnu_h2f_ieee(uVar2);
    fVar8 = (float)fzeros();
    if ((char)((fVar7 < fVar8) + (fVar8 < fVar7) * '\x02' + (NAN(fVar7) || NAN(fVar8)) * '\x03') ==
        '\0') {
      return param_2;
    }
    uVar1 = (uint)param_2 & 0xffff;
    if (uVar1 == 0x7c00) {
      return param_2;
    }
    if (0x7c00 < uVar1) {
      return 0x7e00;
    }
    __gnu_h2f_ieee();
    __gnu_f2h_ieee(fVar7 * 1024.0);
    uVar4 = ((uVar2 & 0xfc00) >> 10) - 10;
  }
  uVar3 = (uVar2 & 0x7ff) << 4;
  if ((uVar4 & 1) == 0) {
    uVar3 = uVar2 << 5 | 0xffff8000;
  }
  uVar5 = (uVar3 & 0xfff0) *
          (ulonglong)*(ushort *)(_L__anon_973084937 + ((uVar2 & 0xffffffff) >> 4 & 0x7f) * 2) >>
          0x10;
  uVar2 = (((0xc000 - (uVar5 * *(ushort *)
                                (_L__anon_973084937 + ((uVar2 & 0xffffffff) >> 4 & 0x7f) * 2) >>
                      0x10) & 0xffff) * uVar5 >> 0x10) - 1 & 0xfff8) >> 3;
  uVar5 = uVar2 * uVar2 + uVar3 * -0x40 + uVar2;
  uVar6 = uVar2 + uVar5 + 1;
  uVar3 = ((uVar5 & 0x8000) >> 0xf) + uVar2 & 0x3ff;
  uVar4 = uVar4 * 0x200 + 0x1e00;
  uVar2 = uVar3 | uVar4 & 0xfffffffffffffc00;
  if ((uVar6 & 0xffff) != 0) {
    __gnu_h2f_ieee((uVar6 ^ uVar5) & 0x8001 | 1);
    uVar2 = uVar3 | uVar4 & 0xfffffc00;
    fVar8 = fVar7;
    __gnu_h2f_ieee(uVar2);
    __gnu_f2h_ieee(fVar8 + fVar7);
  }
  return uVar2;
}

