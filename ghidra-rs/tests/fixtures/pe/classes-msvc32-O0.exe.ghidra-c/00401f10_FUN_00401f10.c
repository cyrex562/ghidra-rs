
undefined4 __cdecl FUN_00401f10(allocator<char> *param_1,uint *param_2)

{
  undefined4 uVar1;
  
  *param_2 = *param_2 + 1;
  uVar1 = FUN_00401ed0(param_1,param_2);
  *param_2 = *param_2 - 1;
  return uVar1;
}

