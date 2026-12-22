
/* WARNING: Removing unreachable block (ram,0x0045eef4) */
/* WARNING: Removing unreachable block (ram,0x0045ef1c) */
/* WARNING: Removing unreachable block (ram,0x0045eee4) */
/* WARNING: Removing unreachable block (ram,0x0045ef08) */
/* WARNING: Removing unreachable block (ram,0x0045eee8) */

ulonglong __fmah(undefined8 param_1,undefined4 param_2,undefined4 param_3,ulonglong param_4)

{
  float fVar1;
  float fVar2;
  double dVar3;
  
  fVar1 = (float)((ulonglong)param_1 >> 0x20);
  __gnu_h2f_ieee(param_2);
  fVar2 = fVar1;
  __gnu_h2f_ieee(param_3);
  param_4 = param_4 & 0xffffffff;
  dVar3 = (double)fVar1 * (double)fVar2;
  __gnu_h2f_ieee(param_4);
  dVar3 = (double)fVar1 * (double)fVar2 + (double)(float)((ulonglong)dVar3 >> 0x20);
  __gnu_f2h_ieee(CONCAT44((int)((ulonglong)dVar3 >> 0x20),(float)dVar3));
  return param_4;
}

