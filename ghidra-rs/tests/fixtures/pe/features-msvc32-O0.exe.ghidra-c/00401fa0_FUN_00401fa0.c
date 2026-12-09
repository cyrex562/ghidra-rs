
int __cdecl FUN_00401fa0(byte *param_1,byte *param_2)

{
  int local_c;
  int local_8;
  
  while( true ) {
    if ((*param_1 == 0) || (*param_2 == 0)) {
      return (uint)*param_1 - (uint)*param_2;
    }
    if (((char)*param_1 < 'A') || ('Z' < (char)*param_1)) {
      local_8 = (int)(char)*param_1;
    }
    else {
      local_8 = (char)*param_1 + 0x20;
    }
    if (((char)*param_2 < 'A') || ('Z' < (char)*param_2)) {
      local_c = (int)(char)*param_2;
    }
    else {
      local_c = (char)*param_2 + 0x20;
    }
    if (local_8 != local_c) break;
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  }
  return local_8 - local_c;
}

