
undefined1 (*) [10] FUN_180016d30(undefined1 (*param_1) [10],undefined1 (*param_2) [10])

{
  ulonglong local_58 [2];
  undefined1 local_48 [10];
  ulonglong local_38 [2];
  undefined1 local_28 [2] [10];
  
  local_28[0] = *param_2;
  local_58[0] = FUN_180026e80((longlong *)local_28);
  local_38[0] = FUN_180016730(local_58);
  FUN_180026250((ulonglong *)local_48,local_38);
  *param_1 = local_48;
  return param_1;
}

