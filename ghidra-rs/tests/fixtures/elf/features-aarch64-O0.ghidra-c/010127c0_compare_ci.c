
int compare_ci(byte *param_1,byte *param_2)

{
  bool bVar1;
  uint local_2c;
  uint local_28;
  byte *local_18;
  byte *local_10;
  
  local_18 = param_2;
  local_10 = param_1;
  while( true ) {
    bVar1 = false;
    if (*local_10 != 0) {
      bVar1 = *local_18 != 0;
    }
    if (!bVar1) {
      return (uint)*local_10 - (uint)*local_18;
    }
    if ((*local_10 < 0x41) || (0x5a < *local_10)) {
      local_28 = (uint)*local_10;
    }
    else {
      local_28 = *local_10 + 0x20;
    }
    if ((*local_18 < 0x41) || (0x5a < *local_18)) {
      local_2c = (uint)*local_18;
    }
    else {
      local_2c = *local_18 + 0x20;
    }
    if (local_28 != local_2c) break;
    local_10 = local_10 + 1;
    local_18 = local_18 + 1;
  }
  return local_28 - local_2c;
}

