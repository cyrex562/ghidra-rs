
/* WARNING: Removing unreachable block (ram,0x00271b54) */
/* WARNING: Removing unreachable block (ram,0x00271c40) */

undefined8 __ledf2(ulonglong param_1,ulonglong param_2)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  
  puVar2 = &_L__anon_973093334;
  if ((0x7ff0000000000000 < (param_1 & 0x7fffffffffffffff)) ||
     (0x7ff0000000000000 < (param_2 & 0x7fffffffffffffff))) goto LAB_00271c2c;
  if ((param_2 & 0x7fffffffffffffff) == 0 && (param_1 & 0x7fffffffffffffff) == 0) {
    puVar2 = &_L__anon_973093336;
    goto LAB_00271c2c;
  }
  if ((longlong)(param_2 & param_1) < 0) {
    if ((longlong)param_1 <= (longlong)param_2) goto LAB_00271c14;
  }
  else if ((longlong)param_2 <= (longlong)param_1) {
LAB_00271c14:
    puVar2 = &_L__anon_973093338;
    if (param_1 == param_2) {
      puVar2 = &_L__anon_973093336;
    }
    goto LAB_00271c2c;
  }
  puVar2 = &_L__anon_973093337;
LAB_00271c2c:
  uVar1 = 1;
  if ((*(byte *)(puVar2 + 1) & 1) != 0) {
    uVar1 = *puVar2;
  }
  return uVar1;
}

