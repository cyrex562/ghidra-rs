
void sqlite3_randomness(int param_1,long param_2)

{
  int iVar1;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    if ((0 < param_1) && (param_2 != 0)) {
      sqlite3_randomness_part_0(param_1,param_2);
      return;
    }
    sqlite3Prng = 0;
  }
  return;
}

