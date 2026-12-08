
basic_string<char,std::char_traits<char>,std::allocator<char>_> *
FUN_140002190(basic_string<char,std::char_traits<char>,std::allocator<char>_> *param_1,void *param_2
             ,ulonglong param_3)

{
  longlong lVar1;
  byte *pbVar2;
  undefined1 local_28;
  byte local_27 [7];
  longlong local_20;
  undefined8 *local_18;
  longlong local_10;
  
  local_20 = *(longlong *)(param_1 + 0x10);
  if ((ulonglong)(*(longlong *)(param_1 + 0x18) - local_20) < param_3) {
    pbVar2 = local_27;
    for (lVar1 = 1; lVar1 != 0; lVar1 = lVar1 + -1) {
      *pbVar2 = 0;
      pbVar2 = pbVar2 + 1;
    }
    param_1 = FUN_140002c20(param_1,param_3,(ulonglong)local_27[0],param_2,param_3);
  }
  else {
    local_10 = local_20 + param_3;
    *(longlong *)(param_1 + 0x10) = local_10;
    local_18 = Myptr((undefined8 *)param_1);
    FUN_140002e00((void *)((longlong)local_18 + local_20),param_2,param_3);
    local_28 = 0;
    FUN_140004970((undefined1 *)((longlong)local_18 + local_20 + param_3),&local_28);
  }
  return param_1;
}

