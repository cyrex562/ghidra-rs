
/* unsigned int std::__detail::__to_chars_len<unsigned int>(unsigned int, int) */

uint std::__detail::__to_chars_len<unsigned_int>(uint param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  uint local_2c;
  uint local_1c;
  
  local_1c = 1;
  uVar1 = param_2 * param_2 * param_2;
  uVar2 = param_2 * uVar1;
  local_2c = param_1;
  while( true ) {
    if (local_2c < (uint)param_2) {
      return local_1c;
    }
    if (local_2c < (uint)(param_2 * param_2)) {
      return local_1c + 1;
    }
    if (local_2c < uVar1) {
      return local_1c + 2;
    }
    if (local_2c < uVar2) break;
    local_2c = local_2c / uVar2;
    local_1c = local_1c + 4;
  }
  return local_1c + 3;
}

