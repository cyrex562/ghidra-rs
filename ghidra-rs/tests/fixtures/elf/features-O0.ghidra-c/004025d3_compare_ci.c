
int compare_ci(byte *param_1,byte *param_2)

{
  byte *local_28;
  byte *local_20;
  int local_10;
  int local_c;
  
  local_28 = param_2;
  local_20 = param_1;
  while( true ) {
    if ((*local_20 == 0) || (*local_28 == 0)) {
      return (uint)*local_20 - (uint)*local_28;
    }
    if (((char)*local_20 < 'A') || ('Z' < (char)*local_20)) {
      local_10 = (int)(char)*local_20;
    }
    else {
      local_10 = (char)*local_20 + 0x20;
    }
    if (((char)*local_28 < 'A') || ('Z' < (char)*local_28)) {
      local_c = (int)(char)*local_28;
    }
    else {
      local_c = (char)*local_28 + 0x20;
    }
    if (local_10 != local_c) break;
    local_20 = local_20 + 1;
    local_28 = local_28 + 1;
  }
  return local_10 - local_c;
}

