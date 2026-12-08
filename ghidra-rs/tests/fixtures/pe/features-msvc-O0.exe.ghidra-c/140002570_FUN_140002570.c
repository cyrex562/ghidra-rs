
int FUN_140002570(byte *param_1,byte *param_2)

{
  byte *local_res8;
  byte *local_res10;
  int local_18;
  int local_14;
  
  local_res8 = param_1;
  local_res10 = param_2;
  while( true ) {
    if ((*local_res8 == 0) || (*local_res10 == 0)) {
      return (uint)*local_res8 - (uint)*local_res10;
    }
    if (((char)*local_res8 < 'A') || ('Z' < (char)*local_res8)) {
      local_18 = (int)(char)*local_res8;
    }
    else {
      local_18 = (char)*local_res8 + 0x20;
    }
    if (((char)*local_res10 < 'A') || ('Z' < (char)*local_res10)) {
      local_14 = (int)(char)*local_res10;
    }
    else {
      local_14 = (char)*local_res10 + 0x20;
    }
    if (local_18 != local_14) break;
    local_res8 = local_res8 + 1;
    local_res10 = local_res10 + 1;
  }
  return local_18 - local_14;
}

