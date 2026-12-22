
/* WARNING: Removing unreachable block (ram,0x00460d30) */
/* WARNING: Removing unreachable block (ram,0x00460cb0) */
/* WARNING: Removing unreachable block (ram,0x00460c30) */
/* WARNING: Removing unreachable block (ram,0x00460c98) */
/* WARNING: Removing unreachable block (ram,0x00460d00) */
/* WARNING: Removing unreachable block (ram,0x00460ce8) */

ulonglong __floorh(undefined8 param_1,ulonglong param_2)

{
  uint uVar1;
  undefined2 uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  float fVar6;
  float fVar7;
  undefined2 local_res7f5;
  
  fVar6 = (float)((ulonglong)param_1 >> 0x20);
  uVar4 = (param_2 & 0xfc00) >> 10;
  uVar5 = (uint)uVar4 & 0x1f;
  uVar3 = param_2;
  if (uVar5 < 0x19) {
    uVar1 = (int)(param_2 << 0x10) >> 0x10;
    if (uVar5 < 0xf) {
      uVar3 = param_2 & 0xffffffff;
      __gnu_h2f_ieee();
      uVar2 = (undefined2)uVar3;
      __gnu_f2h_ieee(fVar6 + INFINITY);
      uVar3 = 0;
      if ((int)uVar1 < 0) {
        local_res7f5 = uVar2;
        __gnu_h2f_ieee(param_2 & 0xffffffff);
        fVar7 = (float)fzeros();
        uVar3 = 0xffffbc00;
        if ((char)((fVar6 < fVar7) + (fVar7 < fVar6) * '\x02' + (NAN(fVar6) || NAN(fVar7)) * '\x03')
            == '\0') {
          uVar3 = param_2;
        }
        return uVar3;
      }
    }
    else {
      uVar4 = -1L << (9U - (char)uVar4 & 0xf);
      if ((uVar1 & ~(uint)uVar4) != 0) {
        __gnu_h2f_ieee();
        __gnu_f2h_ieee(fVar6 + INFINITY);
        return ((ulonglong)(uVar1 >> 0xf) & (uVar4 ^ 0xffffffffffffffff)) + (longlong)(int)uVar1 &
               uVar4;
      }
    }
  }
  return uVar3;
}

