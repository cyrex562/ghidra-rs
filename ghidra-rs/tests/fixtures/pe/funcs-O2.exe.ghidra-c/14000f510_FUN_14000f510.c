
undefined1 (*) [10] FUN_14000f510(undefined1 (*param_1) [10],undefined1 (*param_2) [10])

{
  longlong local_58 [2];
  undefined1 local_48 [10];
  ulonglong local_38 [2];
  undefined1 local_28 [2] [10];
  
  local_28[0] = *param_2;
  local_58[0] = FUN_1400265f0((longlong *)local_28);
  local_38[0] = FUN_14000f300((undefined4 *)local_58);
  FUN_1400259c0((ulonglong *)local_48,local_38);
  *param_1 = local_48;
  return param_1;
}

