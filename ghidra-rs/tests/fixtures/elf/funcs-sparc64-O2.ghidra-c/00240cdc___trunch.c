
/* WARNING: Removing unreachable block (ram,0x00240d54) */
/* WARNING: Removing unreachable block (ram,0x00240cdc) */
/* WARNING: Removing unreachable block (ram,0x00240cf0) */

ulonglong __trunch(undefined8 param_1,ulonglong param_2)

{
  ulonglong uVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  uint local_res7f3;
  
  uVar4 = (uint)((ulonglong)param_1 >> 0x20);
  uVar1 = param_2 & 0xffffffff;
  __gnu_h2f_ieee(uVar1);
  uVar2 = uVar4 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    bVar3 = (char)(uVar4 >> 0x17) + 0x8a;
    if (uVar2 < 0x7f) {
      bVar3 = 1;
    }
    uVar2 = 0xffffffff >> (bVar3 & 0x1f);
    if ((uVar2 & uVar4) != 0) {
      local_res7f3 = uVar4 & ~uVar2;
      __gnu_f2h_ieee(local_res7f3);
      param_2 = uVar1;
    }
  }
  return param_2;
}

