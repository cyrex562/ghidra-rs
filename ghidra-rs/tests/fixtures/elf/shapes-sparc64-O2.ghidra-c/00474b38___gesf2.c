
/* WARNING: Removing unreachable block (ram,0x00474b38) */
/* WARNING: Removing unreachable block (ram,0x00474c0c) */

undefined8 __gesf2(uint param_1,uint param_2)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  
  puVar2 = &_L__anon_973093334;
  if ((0x7f800000 < (param_1 & 0x7fffffff)) || (0x7f800000 < (param_2 & 0x7fffffff)))
  goto LAB_00474bf8;
  if ((param_2 & 0x7fffffff) == 0 && (param_1 & 0x7fffffff) == 0) {
    puVar2 = &_L__anon_973093336;
    goto LAB_00474bf8;
  }
  if ((int)(param_2 & param_1) < 0) {
    if ((int)param_1 <= (int)param_2) goto LAB_00474be0;
  }
  else if ((int)param_2 <= (int)param_1) {
LAB_00474be0:
    puVar2 = &_L__anon_973093338;
    if (param_1 == param_2) {
      puVar2 = &_L__anon_973093336;
    }
    goto LAB_00474bf8;
  }
  puVar2 = &_L__anon_973093337;
LAB_00474bf8:
  uVar1 = 0xffffffffffffffff;
  if ((*(byte *)(puVar2 + 1) & 1) != 0) {
    uVar1 = *puVar2;
  }
  return uVar1;
}

