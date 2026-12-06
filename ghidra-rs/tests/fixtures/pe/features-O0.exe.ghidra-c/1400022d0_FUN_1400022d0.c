
int FUN_1400022d0(byte *param_1,byte *param_2)

{
  bool bVar1;
  int local_34;
  int local_30;
  byte *local_20;
  byte *local_18;
  
  local_20 = param_2;
  local_18 = param_1;
  while( true ) {
    bVar1 = false;
    if (*local_18 != 0) {
      bVar1 = *local_20 != 0;
    }
    if (!bVar1) {
      return (uint)*local_18 - (uint)*local_20;
    }
    if (((char)*local_18 < 'A') || ('Z' < (char)*local_18)) {
      local_30 = (int)(char)*local_18;
    }
    else {
      local_30 = (char)*local_18 + 0x20;
    }
    if (((char)*local_20 < 'A') || ('Z' < (char)*local_20)) {
      local_34 = (int)(char)*local_20;
    }
    else {
      local_34 = (char)*local_20 + 0x20;
    }
    if (local_30 != local_34) break;
    local_18 = local_18 + 1;
    local_20 = local_20 + 1;
  }
  return local_30 - local_34;
}

