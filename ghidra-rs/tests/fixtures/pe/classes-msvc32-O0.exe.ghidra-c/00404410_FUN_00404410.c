
undefined8 __fastcall FUN_00404410(int *param_1)

{
  uint *puVar1;
  undefined8 local_14;
  int local_8;
  
  local_14 = 0;
  for (local_8 = 0; local_8 < param_1[2]; local_8 = local_8 + 1) {
    puVar1 = (uint *)(*param_1 + local_8 * 8);
    local_14 = CONCAT44(local_14._4_4_ + *(int *)(*param_1 + 4 + local_8 * 8) +
                        (uint)CARRY4((uint)local_14,*puVar1),(uint)local_14 + *puVar1);
  }
  return local_14;
}

