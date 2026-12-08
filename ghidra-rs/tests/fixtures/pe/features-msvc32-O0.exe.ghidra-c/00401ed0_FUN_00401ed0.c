
int __cdecl FUN_00401ed0(char *param_1)

{
  bool bVar1;
  int local_c;
  
  local_c = 0;
  bVar1 = false;
  for (; *param_1 != '\0'; param_1 = param_1 + 1) {
    if (*param_1 == ' ') {
      bVar1 = false;
    }
    else if (!bVar1) {
      bVar1 = true;
      local_c = local_c + 1;
    }
  }
  return local_c;
}

