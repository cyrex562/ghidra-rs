
/* WARNING: Removing unreachable block (ram,0x00480a1c) */
/* WARNING: Removing unreachable block (ram,0x00480a60) */
/* WARNING: Removing unreachable block (ram,0x00480a34) */

ulonglong __lshrti3(ulonglong param_1,undefined8 param_2,int param_3)

{
  if (0x3f < param_3) {
    return 0;
  }
  if (param_3 != 0) {
    param_1 = param_1 >> ((byte)param_3 & 0x3f);
  }
  return param_1;
}

