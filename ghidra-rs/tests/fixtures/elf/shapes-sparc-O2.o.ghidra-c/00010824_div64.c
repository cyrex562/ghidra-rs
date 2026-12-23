
/* WARNING: Removing unreachable block (ram,0x00010824) */
/* WARNING: Removing unreachable block (ram,0x00010840) */
/* WARNING: Removing unreachable block (ram,0x00010858) */

undefined8 div64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  if (param_4 == 0 && param_3 == 0) {
    return 0;
  }
  FUN_00010840(param_1,param_2,param_3,param_4);
  return CONCAT44(param_2,param_1);
}

