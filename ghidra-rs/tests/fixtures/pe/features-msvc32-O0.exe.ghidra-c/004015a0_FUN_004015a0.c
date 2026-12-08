
float10 __cdecl FUN_004015a0(int param_1,undefined4 param_2,undefined1 param_3)

{
  double dVar1;
  uint in_stack_0000003c;
  double local_10;
  int local_8;
  
  local_10 = 0.0;
  for (local_8 = 0; local_8 < 4; local_8 = local_8 + 1) {
    local_10 = local_10 + *(double *)(&param_3 + local_8 * 8);
  }
  dVar1 = local_10;
  FUN_00402ec0(in_stack_0000003c);
  return (float10)(dVar1 + local_10 + (double)param_1);
}

