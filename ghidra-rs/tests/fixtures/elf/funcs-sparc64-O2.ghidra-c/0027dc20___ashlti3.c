
/* WARNING: Removing unreachable block (ram,0x0027dc20) */
/* WARNING: Removing unreachable block (ram,0x0027dc64) */
/* WARNING: Removing unreachable block (ram,0x0027dc38) */

ulonglong __ashlti3(ulonglong param_1,ulonglong param_2,int param_3)

{
  byte bVar1;
  
  bVar1 = (byte)param_3;
  if (0x3f < param_3) {
    return param_2 << (bVar1 & 0x3f);
  }
  if (param_3 != 0) {
    param_1 = param_2 >> (-bVar1 & 0x3f) | param_1 << (bVar1 & 0x3f);
  }
  return param_1;
}

