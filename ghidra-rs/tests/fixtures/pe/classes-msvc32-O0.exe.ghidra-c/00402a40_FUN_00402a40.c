
int __cdecl FUN_00402a40(int param_1,undefined1 param_2)

{
  int iVar1;
  int local_c;
  int local_8;
  
  local_c = 0;
  for (local_8 = 0; local_8 < param_1; local_8 = local_8 + 1) {
    iVar1 = FUN_004018d0(&param_2,local_8);
    local_c = iVar1 + local_c;
  }
  return local_c;
}

