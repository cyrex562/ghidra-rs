
int sqlite3_strnicmp(byte *param_1,byte *param_2,int param_3)

{
  uint uVar1;
  uint uVar2;
  
  if (param_1 == (byte *)0x0) {
    return -(uint)(param_2 != (byte *)0x0);
  }
  if (param_2 == (byte *)0x0) {
    return 1;
  }
  if (0 < param_3) {
    uVar1 = param_3 + 1;
    do {
      uVar2 = 0;
      if (((ulong)*param_1 == 0) ||
         (uVar2 = (uint)(byte)sqlite3UpperToLower[*param_1],
         sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[*param_2])) {
        return uVar2 - (byte)sqlite3UpperToLower[*param_2];
      }
      uVar1 = uVar1 - 1;
      param_2 = param_2 + 1;
      param_1 = param_1 + 1;
    } while (1 < uVar1);
  }
  return 0;
}

