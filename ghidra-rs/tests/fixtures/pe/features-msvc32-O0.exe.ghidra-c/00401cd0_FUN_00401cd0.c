
int __cdecl FUN_00401cd0(int param_1)

{
  int local_c;
  int local_8;
  
  local_c = 0;
  for (local_8 = 0; (local_8 < param_1 && (local_8 < 4)); local_8 = local_8 + 1) {
    local_c = *(int *)(&DAT_00405128 + local_8 * 0x18) + *(int *)(local_8 * 0x10 + 0x405138) +
              local_c;
  }
  return local_c;
}

