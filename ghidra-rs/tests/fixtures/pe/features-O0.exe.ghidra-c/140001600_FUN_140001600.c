
undefined1 (*) [16] FUN_140001600(undefined1 (*param_1) [16],uint param_2,double param_3)

{
  int local_24;
  
  FUN_140003d60(param_1,0,0x40);
  *(uint *)*param_1 = param_2;
  for (local_24 = 0; local_24 < 4; local_24 = local_24 + 1) {
    *(double *)(*param_1 + (longlong)local_24 * 8 + 8) = param_3 + (double)local_24;
    *(longlong *)(param_1[3] + 8) =
         (longlong)*(double *)(*param_1 + (longlong)local_24 * 8 + 8) +
         *(longlong *)(param_1[3] + 8);
  }
  FUN_140003c20(param_1[2] + 8,0x10,"big-%d",(ulonglong)param_2);
  return param_1;
}

